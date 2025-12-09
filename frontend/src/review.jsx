import React, { useEffect } from 'react'
import { useNavigate, useParams } from 'react-router-dom';
import { useGetScan } from './getScan';
import { ChevronLeft, Loader2 } from 'lucide-react';
import { Button } from './components/ui/button';
import { Card,CardHeader, CardTitle } from './components/ui/card';
import { Badge } from './components/ui/badge';
import { DiffEditor, Editor } from '@monaco-editor/react';
import { useFlag } from './flag.js';
  const getSeverityColor = (severity) => {
    const colors = {
      CRITICAL: "bg-red-500/10 text-red-400 border-red-300",
      HIGH: "bg-orange-500/10 text-orange-400 border-orange-300",
      MEDIUM: "bg-yellow-500/10 text-yellow-400 border-yellow-300",
      LOW: "bg-blue-500/10 text-blue-400 border-blue-300",
    }
    return colors[severity] || colors.LOW
  }

  const detectLanguage = (filePath) => {
    if (!filePath) return 'plaintext';
    const ext = filePath.split('.').pop().toLowerCase();
    const mapping = {
      'js': 'javascript',
      'jsx': 'javascript',
      'ts': 'typescript',
      'tsx': 'typescript',
      'py': 'python',
      'java': 'java',
      'rb': 'ruby',
      'go': 'go',
      'php': 'php',
      'cs': 'csharp',
      'cpp': 'cpp',
      'c': 'c',
      'html': 'html',
      'css': 'css',
      'json': 'json',
      'xml': 'xml',
      'yaml': 'yaml',
      'yml': 'yaml',
      'sh': 'shell',
    };
    return mapping[ext] || 'plaintext';
  }
const Review = () => {

  

  // get param from url
    const { scanId } = useParams();
    const { data, isLoading, isError } = useGetScan(scanId);
    const navigate = useNavigate();
    const [selectedFinding, setSelectedFinding] = React.useState(data?.findings[0] || null);

    console.log(scanId);


    useEffect(() => {
        if (data && data.findings.length > 0 ) {
            setSelectedFinding(data.findings[0]);
        }
    }, [data]);

    const { mutate, isPending } = useFlag(scanId);

    console.log(selectedFinding);

    if (isLoading) {
      return <div className='h-full w-full items-center justify-center flex'><Loader2 className='animate-spin'/></div>;
    }


    if (isError) {
        return <div className='h-full w-full items-center justify-center flex text-destructive'>
            Error fetching scans. Please try again later.
        </div>;
    }

    const handleFlagClick = () => {
      if (!isPending && selectedFinding) {
        mutate({ vuln_id: selectedFinding.id });
      }
    };

  return (
    <div className='h-full grid grid-rows-[auto_1fr] gap-6 py-4'>
      <div className='flex items-center text-lg font-medium gap-4'>
        <Button className="cursor-pointer" variant="outline" onClick={() => navigate("/")}><ChevronLeft className='size-5 ' />
         
        </Button>
         {data?.scan?.commit_hash.slice(0, 24)}...

      </div>

      <div className='flex gap-8'>

        <Card className={'w-fit max-h-128 max-w-80'}>
          <CardHeader>
            <CardTitle >Vulnerabilities ({data?.scan?.total_vulnerabilities}/{data?.findings?.length})</CardTitle>
            
          </CardHeader>
          <div className='flex flex-col grid-rows gap-2 px-4'>
            {data?.findings.length === 0 ? (
                  <div className="text-muted-foreground text-sm">No vulnerabilities found</div>
                ) : (
                  data?.findings.map((finding) => (
                    <button
                      key={finding.id}
                      onClick={() => setSelectedFinding(finding)}
                      className={`w-full p-3 rounded-lg border cursor-pointer text-left transition-colors ${
                        selectedFinding?.id === finding.id
                          ? " border-border ring-neutral-700 ring-2 ring-offset-1"
                          : "bg-muted/30 border-border hover:bg-muted/50"
                      }`}
                    >
                      <div className="flex items-start justify-between gap-2 min-w-45 max-w-45">
                        <div className={`flex-1 min-w-0 ${finding.is_false_positive ? 'opacity-50' : ''}`}>
                          <p className="font-mono text-xs text-muted-foreground">
                            {finding.file_path?.split("/").pop()}:{finding.line_number}
                          </p>
                          <p className="text-sm font-medium text-foreground truncate ">{finding.vuln_type}</p>
                        </div>
                        <Badge className={`shrink-0 ml-4 ${getSeverityColor(finding.severity)} border`}>
                          {finding.severity}
                        </Badge>
                      </div>
                    </button>
                  ))
                )}
          </div>

        </Card>

        <div className='flex-1 h-full flex flex-col gap-6 relative border shadow-sm rounded-md bg-white'>
          <div className='h-full w-full p-6   flex flex-col gap-6'>
            <div className='w-full px-4'>
              <h2 className='text-xl font-semibold'>{selectedFinding?.vuln_type}</h2>
              <p className='text-base text-muted-foreground mb-2'>{selectedFinding?.file_path} : {selectedFinding?.line_number}</p>
              <Badge className={`absolute right-10 top-6  ${getSeverityColor(selectedFinding?.severity)} border`}>
                {selectedFinding?.severity}
              </Badge>

             
              <p className='max-w-full text-lg text-wrap'>
                {selectedFinding?.description} 

                
              </p>
               

              
              
            </div>

            <div className='flex flex-col gap-2'>

              {
                !selectedFinding?.is_false_positive ?
                 <div className='text-base px-4' >
                  Not a real issue? <Button onClick={handleFlagClick} variant="link" className='p-0 m-0 text-base text-green-600 hover:text-green-700 leading-none cursor-pointer' >Mark as a False Positive</Button>
                
                  </div>
                  :

                  <div className='text-base px-4' >
                    is this a real issue? <Button onClick={handleFlagClick} variant="link" className='p-0 m-0 text-base text-red-600 hover:text-red-700 leading-none cursor-pointer' >Mark as an Issue</Button>
                  </div>
              }

              <div className="flex-1 bg-white rounded-xl border overflow-hidden relative ">
                
                    <div className='absolute top-0 px-4 flex justify-around w-full py-2 bg-white text-sm text-slate-900 font-medium z-10 '>
                          <span >{selectedFinding?.file_path} (Vulnerable Code)</span>
                          <span >{selectedFinding?.file_path} (AI Suggested Fix)</span>
                    </div>
                    <div className="h-full pt-10">
                        <DiffEditor 
                            height="500px" 
                            theme="vs-light"
                            // Pass the vulnerable code to 'original' (left side)
                            original={selectedFinding?.vulnerable_code }
                            // Pass the fixed code to 'modified' (right side)
                            modified={selectedFinding?.fixed_code }
                            // Use the detected language function
                            language={detectLanguage(selectedFinding?.file_path)} 
                            options={{
                                readOnly: true, // Crucial for security and integrity
                                minimap: { enabled: false },
                                fontSize: 14,
                                scrollBeyondLastLine: false,
                                // Add this option to see the diff bars on the side
                                renderSideBySide: true, 
                            }}
                        />
                    </div>
              </div>
            </div>

          </div>

        </div>

      </div>
    </div>
  )
} 

export default Review