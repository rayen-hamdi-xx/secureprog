import csv
import os
import chromadb
from langchain_ollama import OllamaEmbeddings
from django.conf import settings

class SecurityRAG:
    def __init__(self):
        # Ensure the chroma DB folder exists inside the container
        db_path = os.path.join(settings.BASE_DIR, 'chroma_db_data')
        self.client = chromadb.PersistentClient(path=db_path)
        
        self.collection = self.client.get_or_create_collection(name="security_rules")
        
        self.embedding_fn = OllamaEmbeddings(
            model="nomic-embed-text",
            base_url=settings.OLLAMA_URL
        )

    def ingest_knowledge_base(self):
        # Try two possible locations for the CSV
        possible_paths = [
            "/demo_data/security_rules.csv",           # Docker Volume Path
            os.path.join(settings.BASE_DIR, 'security_rules.csv') # Local dev path
        ]
        
        csv_path = None
        for p in possible_paths:
            if os.path.exists(p):
                csv_path = p
                break
        
        if not csv_path:
            print(f"❌ RAG Error: Could not find security_rules.csv. Checked: {possible_paths}")
            return

        print(f"🧠 Ingesting Knowledge from: {csv_path}")
        
        try:
            with open(csv_path, mode='r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    doc_id = row['id']
                    # Simple check to avoid re-embedding existing rules
                    existing = self.collection.get(ids=[doc_id])
                    if not existing['ids']:
                        combined_text = f"Vulnerability: {row['name']}\nDescription: {row['description']}\nFix: {row['fix_pattern']}"
                        vector = self.embedding_fn.embed_query(combined_text)
                        self.collection.add(
                            ids=[doc_id],
                            embeddings=[vector],
                            documents=[combined_text],
                            metadatas=[{"category": row['category']}]
                        )
                        print(f"   - Indexed {doc_id}")
            print("✅ RAG Knowledge Base Updated!")
        except Exception as e:
            print(f"❌ RAG Ingestion Failed: {e}")

    def retrieve_context(self, code_snippet):
        try:
            query_vector = self.embedding_fn.embed_query(code_snippet)
            results = self.collection.query(query_embeddings=[query_vector], n_results=1)
            if results['documents'][0]:
                return results['documents'][0][0]
        except Exception as e:
            print(f"RAG Retrieval Warning: {e}")
        return "General Security Analysis"