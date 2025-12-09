import React from 'react'
import { useGetAllScans } from './getAllScans'
import { Loader2 , FolderGit  } from 'lucide-react';
import { Skeleton  } from './components/ui/skeleton';
import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import {
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty"
import { Button } from './components/ui/button';
import VulCard from './vulCard';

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

const Home = () => {

    const [selectedRepo, setSelectedRepo] = React.useState(null);

    const { data, isLoading, isError } = useGetAllScans();

    if (isLoading) {
        return <div className='h-full  grid grid-rows-[auto_1fr] gap-8 py-8'>
                    <div className='grid grid-cols-4 gap-4'>
                        <Skeleton className='h-32  col-span-1 rounded-md'/>
                        <Skeleton className='h-32  col-span-1 rounded-md'/>
                        <Skeleton className='h-32  col-span-1 rounded-md'/>
                        <Skeleton className='h-32  col-span-1 rounded-md'/>
                    </div>
                    <div className='h-full w-full items-center justify-center flex'><Loader2  className='animate-spin'/></div>
                </div>;
    }

    if (isError) {
        return <div className='h-full w-full items-center justify-center flex text-destructive'>
            Error fetching scans. Please try again later.
        </div>;
    }

    console.log(data);

  return (
    <div className='h-full grid grid-rows-[auto_1fr] gap-8 py-8  px-27'>
        <div className='grid grid-cols-4 gap-4'>
            <div className='p-4 flex flex-col gap-2 border bg-white rounded-md shadow-xs hover:shadow-sm transtition-all duration-300'>
                <div className='text-gray-800 font-medium'>Merges Scanned</div>
                <div className='flex flex-col gap-1'>
                    <p className='text-3xl font-bold '>{
                    data?.scans?.filter((scan) => scan.status === 'completed').length
                    }</p>
                    <p className='text-gray-600 '>{data?.scans?.length} total</p>
                </div>
            </div>

            <div className='p-4 flex flex-col gap-2 border bg-white rounded-md shadow-xs hover:shadow-sm transtition-all duration-300'>
                <div className='text-gray-800 font-medium'>Files Analyzed</div>
                <div className='flex flex-col gap-1'>
                    <p className='text-3xl font-bold '>{
                    data?.scans?.reduce((acc, scan) => acc + (scan.files_analyzed ? scan.files_analyzed : 0), 0)
                    }</p>
                    <p className='text-gray-600 '>{formatNumber(data?.scans?.reduce((acc, scan) => acc + (scan.lines_analyzed ? scan.lines_analyzed : 0), 0))} lines</p>
                </div>
            </div>

            <div className='p-4 flex flex-col gap-2  border bg-white rounded-md shadow-xs hover:shadow-sm transtition-all duration-300'>
                <div className='text-gray-800 font-medium'>Vulnerabilities Found</div>
                <div className='flex flex-col gap-1'>
                    <p className='text-3xl font-bold text-red-600'>{
                    data?.scans?.reduce((acc, scan) => acc + (scan.total_vulnerabilities ? scan.total_vulnerabilities : 0), 0) 
                    }</p>
                    <p className='text-gray-600 '>Across {data?.scans?.length} scan{data?.scans?.length === 1 ? '' : 's'}</p>
                </div>
            </div>
            
            <div className='p-4 flex flex-col gap-2  border bg-white rounded-md shadow-xs hover:shadow-sm transtition-all duration-300'>
                <div className='text-gray-800 font-medium'>False Positives</div>
                <div className='flex flex-col gap-1'>
                    <p className='text-3xl font-bold text-green-600'>{
                    data?.scans?.reduce((acc, scan) => acc + (scan.findings_count ? scan.findings_count : 0), 0) - data?.scans?.reduce((acc, scan) => acc + (scan.total_vulnerabilities ? scan.total_vulnerabilities : 0), 0) 
                    }</p>
                    <p className='text-gray-600 '>marked as invalid</p>
                </div>
            </div>

          
        </div>
        <div className='h-full w-full'>
            {/* Render scan data here */
                data?.scans && data?.scans?.length > 0 ? (
                <div className='flex flex-col gap-6'>
                    <div className='flex items-center gap-6'>
                        <div className='text-base font-semibold'>
                            Filter by Repository:
                        </div>
                        
                        <div className='flex items-center flex-wrap gap-4'>
                            <Button key="all" variant={selectedRepo === null ? "default" : "outline"} className=' h-auto' onClick={() => setSelectedRepo(null)}>
                                All ({data?.scans?.length || 0})
                            </Button>
                            {data?.filter_options?.repositories?.map((repo) => (
                                <Button onClick={() => setSelectedRepo(repo.id)} key={repo.id} variant={selectedRepo === repo.id ? "default" : "outline"} className=' h-auto'>
                                    {repo?.name} ({data?.scans?.filter((scan) => scan.repository.id === repo.id).length || 0})
                                </Button>
                            ))}
                        </div>
                    </div>

                    <div className='grid grid-cols-3 gap-4'>
                        {
                            data?.scans
                            .filter((scan) => selectedRepo ? scan.repository.id === selectedRepo : true)
                            .map((scan) => (
                                <VulCard key={scan.id} scan={scan} />
                            ))
                        }
                    </div>

                </div>
                ) : (
                    <Empty className='h-full'>
                    <EmptyHeader>
                        <EmptyMedia variant="icon">
                        <FolderGit />
                        </EmptyMedia>
                        <EmptyTitle>No Scans Yet</EmptyTitle>
                        <EmptyDescription>
                        You haven&apos;t merged any commits yet. Get started by merging
                        your first commit.
                        </EmptyDescription>
                    </EmptyHeader>
                    
                    </Empty>
                )   
            
            }
        </div>

    </div>
  )
}

export default Home