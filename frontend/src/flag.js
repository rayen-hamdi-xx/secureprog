import { useMutation, useQueryClient } from "@tanstack/react-query";
import { api } from "./getAllScans";

// Fetcher
const flagFinding = async ({ vuln_id }) => {
  const { data } = await api.patch(`/vulnerability/${vuln_id}/`);
  return data;
};

// Hook
export const useFlag = (scanId) => {
  const qc = useQueryClient();

  return useMutation({
    mutationFn: ({ vuln_id }) => flagFinding({ vuln_id }),

    onSuccess: () => {
      qc.invalidateQueries(["review", scanId]);
      qc.invalidateQueries(["scans"]);
    },
  });
};
