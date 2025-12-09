import requests
import json
from django.conf import settings
from tree_sitter import Language, Parser
import tree_sitter_python, tree_sitter_java, tree_sitter_javascript

# 1. IMPORT THE RAG ENGINE
from .rag_engine import SecurityRAG

# 2. INITIALIZE RAG (Global Singleton)
# We load the vector database once when Django starts to save time.
rag_engine = SecurityRAG()

# Attempt to load the CSV rules on startup
try:
    rag_engine.ingest_knowledge_base()
except Exception as e:
    print(f"⚠️ RAG Engine Warning: Could not ingest knowledge base. {e}")

# ---------------------------------------------------------
# PART A: AST PARSING (Structure)
# ---------------------------------------------------------
def get_ast_structure(code_bytes, file_extension):
    """
    Parses code to find Functions & Classes.
    """
    try:
        if file_extension == '.py':
            lang = Language(tree_sitter_python.language())
        elif file_extension == '.java':
            lang = Language(tree_sitter_java.language())
        elif file_extension == '.js':
            lang = Language(tree_sitter_javascript.language())
        else:
            return "Structure extraction not supported for this file type."

        parser = Parser()
        parser.set_language(lang)
        tree = parser.parse(code_bytes)
        
        cursor = tree.walk()
        structure_summary = []
        
        visited_children = False
        while True:
            if not visited_children:
                if cursor.node.type in ['function_definition', 'class_definition', 'method_declaration']:
                    start_line = cursor.node.start_point[0] + 1
                    structure_summary.append(f"{cursor.node.type} found at line {start_line}")
            
            if cursor.goto_first_child():
                visited_children = False
            elif cursor.goto_next_sibling():
                visited_children = False
            elif cursor.goto_parent():
                visited_children = True
            else:
                break
                
        return "\n".join(structure_summary) if structure_summary else "No complex structure found."

    except Exception as e:
        return f"AST Error: {str(e)}"

# ---------------------------------------------------------
# PART B: ANALYSIS (LLM + RAG)
# ---------------------------------------------------------
def analyze_code_with_ollama(code_content, filename):
    """
    Sends Code + AST Context + RAG Knowledge to DeepSeek.
    """
    ollama_url = f"{settings.OLLAMA_URL}/api/generate"
    file_ext = '.' + filename.split('.')[-1]
    
    # 1. Get AST Context (The "Structure")
    ast_context = get_ast_structure(bytes(code_content, "utf8"), file_ext)

    # 2. Get RAG Context (The "Knowledge")
    # We send the first 1000 characters of code to find the most relevant security rule.
    # This searches your CSV/ChromaDB for matches (e.g., "SQL Injection").
    try:
        rag_knowledge = rag_engine.retrieve_context(code_content[:1000])
        print(f"RAG Knowledge Retrieved for {filename}: {rag_knowledge[:100]}...")
    except Exception as e:
        print(f"RAG Retrieval failed: {e}")
        rag_knowledge = "Analyze for general OWASP Top 10 vulnerabilities."

    # 3. Build the System Prompt
    system_prompt = f"""
    You are a Senior Security Engineer. Analyze the code for vulnerabilities.
    
    ----------
    RELEVANT SECURITY KNOWLEDGE BASE (Strictly follow this rule):
    "{rag_knowledge}"
    ----------
    
    AST Structure Context:
    {ast_context}
    
    Instructions:
    1. If the code violates the rule in the Knowledge Base, flag it immediately.
    2. Provide a 'fixed_code' snippet that solves the issue.
    3. Output strictly in JSON format:
    {{
      "issues": [
        {{
          "vuln_type": "SQL Injection",
          "severity": "HIGH", 
          "line_number": 10,
          "description": "Short explanation referencing the knowledge base",
          "fixed_code": "The secure version of the code snippet only"
        }}
      ]
    }}
    If no issues, return {{ "issues": [] }}
    """

    user_message = f"Filename: {filename}\nCode:\n{code_content}"

    try:
        print(f"🚀 DEBUG: Sending request to {ollama_url} with model 'deepseek-coder-v2'...", flush=True)
        
        # 4. Call Ollama
        response = requests.post(ollama_url, json={
            "model": "deepseek-coder:6.7b", 
            "prompt": f"{system_prompt}\n\n{user_message}",
            "stream": False,
            "format": "json" 
        }, timeout=180) 

        # --- DEBUGGING BLOCK START ---
        print(f"📡 DEBUG: Status Code: {response.status_code}", flush=True)
        print(f"📝 DEBUG: Raw Response: {response.text[:500]}...", flush=True) # Print first 500 chars
        
        if response.status_code != 200:
            print("❌ CRITICAL: Ollama returned an error!", flush=True)
            return {"issues": []}
        # --- DEBUGGING BLOCK END ---

        # 5. Robust JSON Parsing
        result = response.json()
        ai_text = result.get('response', '{}')
        
        if "```json" in ai_text:
            ai_text = ai_text.replace("```json", "").replace("```", "")
            
        return json.loads(ai_text)

    except Exception as e:
        # PRINT THE ACTUAL ERROR
        print(f"🔥 CRITICAL EXCEPTION for {filename}: {e}", flush=True)
        import traceback
        traceback.print_exc() # Prints the full stack trace to logs
        return {"issues": []}