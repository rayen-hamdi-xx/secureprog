import { useQuery } from "@tanstack/react-query";
import { api } from "./getAllScans";

// Fetcher
const fetchScans = async (scanId) => {
  const { data } = await api.get(`/scans/${scanId}/`);
  return data;
};

// React Query hook
export const useGetScan = (scanId) => {
  return useQuery({
    queryKey: ['review', scanId],
    queryFn: () => fetchScans(scanId),
    staleTime: 10_000,          // Data stays fresh for 10 seconds
    refetchInterval: 10_000,    // Automatically refetch every 10 seconds
  });
};