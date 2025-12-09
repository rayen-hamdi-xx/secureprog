// src/lib/api.js
import axios from 'axios';
import { useQuery } from '@tanstack/react-query';

// Single axios instance
export const api = axios.create({
  baseURL: import.meta.env.VITE_API_URL+'/api' || 'http://localhost:8000/api',
  headers: { 'Content-Type': 'application/json' },
});

// export the querty client
// src/lib/queryClient.js
import { QueryClient } from '@tanstack/react-query';

export const queryClient = new QueryClient();

// Fetcher
const fetchScans = async () => {
  const { data } = await api.get('/scans/');
  return data;
};

// React Query hook
export const useGetAllScans = () => {
  return useQuery({
    queryKey: ['scans'],
    queryFn: fetchScans,
    staleTime: 10_000,          // Data stays fresh for 10 seconds
    refetchInterval: 10_000,    // Automatically refetch every 10 seconds
  });
};
