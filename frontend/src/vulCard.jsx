import { Circle, CircleCheck, CircleQuestionMark, CircleX, Dot, GitBranch, GitCommit, Github, Loader2, X } from 'lucide-react'
import React from 'react'
import { Avatar } from './components/ui/avatar';
import { Button } from './components/ui/button';
import { useNavigate } from 'react-router-dom';
import { AvatarImage } from '@radix-ui/react-avatar';

const formatNumber = (num) => {
    if (!num && num !== 0) return '0';
    // handle ks ms etc.
    if (num >= 1_000_000) {
        return (num / 1_000_000).toFixed(1) + 'M';
    } else if (num >= 1_000) {
        return (num / 1_000).toFixed(1) + 'K';
    }
    return num.toString();
}

const getStatusColor = (status) => {
    switch (status.toLowerCase()) {
        case 'completed':
            return 'bg-green-100 text-green-600';
        case 'loading':
            return 'bg-blue-100 text-blue-600';
        case 'failed':
            return 'bg-red-100 text-red-600';
        case "unsupported":
           return 'bg-yellow-100 text-yellow-500';
        default:
            return 'bg-gray-100 text-gray-700';
    }
}

const getscoreColor = (score) => {
    if (score >= 80) {
        return 'bg-green-100 text-green-600';
    } else if (score >= 50) {
        return 'bg-yellow-100 text-yellow-600';
    } else {
        return 'bg-red-100 text-red-600';
    }
}




const VulCard = ({ scan }) => {
    console.log(scan);
    const navigate = useNavigate();

    const gotToScanDetails = (scanId) => {
        navigate(`/reviews/${scanId}`);
    }
    
return (
    <div onClick={()=> gotToScanDetails(scan.id)} className='p-4 flex cursor-pointer flex-col gap-2 border bg-white rounded-md shadow-xs hover:shadow-sm transtition-all duration-300 relative'>
        

         {
            (scan.security_score && scan.status === "completed") ?
            <div className={`px-2 py-1 rounded-md absolute flex items-center w-fit top-4 right-3  text-xs font-medium bg-gray-100 text-gray-700 ${getscoreColor(scan.security_score)}`}>
            {scan.security_score}/100
            </div>
            : null
         }
            <div className='text-foreground font-semibold flex items-center gap-2'>
                    <div className={`p-2 bg-gray-100 rounded-full ${getStatusColor(scan.status)}`}>
                            {
                                scan.status === 'loading' ?
                                <Loader2 className='size-6 animate-spin ' />
                                :
                                scan.status === 'failed' ?
                                 <CircleX className=' size-6 ' />
                                :
                                 scan.status === 'unsupported' ?
                                 <CircleQuestionMark className=' size-6 ' />
                                : 
                                 <CircleCheck className=' size-6 ' />
                            }
                    </div>
                    <div className='flex flex-col'>
                            <h2 className='mb-1 text-ellipsis leading-none '>
                                            <span>{scan.commit_hash.substring(0, 24)}...</span>
                                           
                            </h2>
                            <h3 className='text-gray-500 font-normal text-sm leading-none flex items-center gap-1'>
                                    <span>{scan?.timestamp && new Date(scan.timestamp).toLocaleString()}</span>
                                     <span className='bg-gray-100 border rounded-full text-xs px-3 py-0.75 ml-1 mt-0.75 text-foreground leading-none '>
                                                 {
                                                    <GitBranch className='inline-block mr-1 size-3' />
                                                 }
                                                {scan.branch_name}
                                                
                                                </span>
                            </h3>
                    </div>

            </div>

            <div className='flex  text-sm text-gray-700  mt-4'>
                <p>
                    <span className='font-medium text-foreground'>{scan.files_analyzed}</span> file{scan.files_analyzed === 1 ? '' : 's'}
                </p>
                <Dot className='text-gray-500'/>
                <p>
                    <span className='font-medium'>{formatNumber(scan.lines_analyzed)}</span> line{scan.lines_analyzed === 1 ? '' : 's'}
                </p>
                <Dot className='text-gray-500'/>
                <p>
                    <span className='font-medium'>{scan.total_vulnerabilities}</span> {scan.total_vulnerabilities === 1 ? 'vulnerability' : 'vulnerabilities'}
                </p>
                <Dot className='text-gray-500'/>
                <p>
                    <span className='font-medium'>{(scan.findings_count - scan.total_vulnerabilities)}</span>  false positive{(scan.findings_count - scan.total_vulnerabilities) === 1 ? '' : 's'}
                </p>
            </div>

            <div className='grid grid-cols-2 grid-rows-2 gap-x-4 gap-y-4 mt-2'>
                <div className='border-red-300 border rounded-md bg-red-100 text-red-600 p-2 px-3' >
                    <p>{scan.critical_count}</p>
                    <p className='text-sm'>Critical</p>
                </div>

                <div className='border-orange-300 border rounded-md bg-orange-100 text-orange-600 p-2 px-3' >
                    <p>{scan.high_count}</p>
                    <p className='text-sm'>High</p>
                </div>

                <div className='border-yellow-300 border rounded-md bg-yellow-50 text-yellow-600 p-2 px-3' >
                    <p>{scan.medium_count}</p>
                    <p className='text-sm'>Medium</p>
                </div>

                <div className='border-blue-300 border rounded-md bg-blue-100 text-blue-600 p-2 px-3' >
                    <p>{scan.low_count}</p>
                    <p className='text-sm'>Low</p>
                </div>

                

            </div>

            <div className='mt-3 flex justify-between items-center'> 
                <div className='flex items-center text-sm text-gray-700 gap-2'>
                    <Avatar className='size-5'>
                        <AvatarImage  src={scan.avatar_url} alt={scan.triggered_by} />
                        
                    </Avatar>

                    {scan.triggered_by}
                </div>

                <div className='flex items-center text-sm text-gray-700'>
                    <Github className='inline-block mr-1 size-4' />
                    {
                        scan.repository.git_url ?
                                            <Button  variant={"link"} href={scan.repository.git_url ? scan.repository.git_url : '#'} onClick={(e) => e.preventDefault()} className='mx-0 px-0  cursor-pointer leading-none mb-0.5'>{scan.repository.name}</Button>
                    :
                    <p className='leading-none mb-0.5'>{scan.repository.name}</p>
                    }

                </div>
            </div>

    </div>
)
}

export default VulCard