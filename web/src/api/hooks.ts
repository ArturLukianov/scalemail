import {
  keepPreviousData,
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query"

import { api, unwrap, type MessageQuery, type Window } from "./client"

const PAGE_SIZE = 50

export function useMessages(filter: Omit<MessageQuery, "cursor" | "limit">) {
  return useInfiniteQuery({
    queryKey: ["messages", filter],
    initialPageParam: undefined as string | undefined,
    queryFn: ({ pageParam, signal }) =>
      unwrap(
        api.GET("/messages", {
          params: { query: { ...filter, limit: PAGE_SIZE, cursor: pageParam } },
          signal,
        })
      ),
    getNextPageParam: (last) => last.next_cursor || undefined,
    placeholderData: keepPreviousData,
  })
}

export function useMessage(id: string) {
  return useQuery({
    queryKey: ["message", id],
    queryFn: ({ signal }) =>
      unwrap(api.GET("/messages/{id}", { params: { path: { id } }, signal })),
  })
}

export function useOverview(since: Window) {
  return useQuery({
    queryKey: ["overview", since],
    queryFn: ({ signal }) =>
      unwrap(api.GET("/stats/overview", { params: { query: { since } }, signal })),
    placeholderData: keepPreviousData,
    refetchInterval: 30_000,
  })
}

export function usePluginStats(since: Window) {
  return useQuery({
    queryKey: ["plugin-stats", since],
    queryFn: ({ signal }) =>
      unwrap(api.GET("/stats/plugins", { params: { query: { since } }, signal })),
    placeholderData: keepPreviousData,
  })
}

export function useRules(since: Window) {
  return useQuery({
    queryKey: ["rules", since],
    queryFn: ({ signal }) => unwrap(api.GET("/rules", { params: { query: { since } }, signal })),
    placeholderData: keepPreviousData,
  })
}

export function useFeeds() {
  return useQuery({
    queryKey: ["feeds"],
    queryFn: ({ signal }) => unwrap(api.GET("/feeds", { signal })),
  })
}

export function usePolicy() {
  return useQuery({
    queryKey: ["config"],
    queryFn: ({ signal }) => unwrap(api.GET("/config", { signal })),
    staleTime: 5 * 60_000,
  })
}

/** Release or delete one quarantined message. */
export function useQuarantineAction() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async ({ id, action }: { id: string; action: "release" | "delete" }) => {
      if (action === "release") {
        await unwrap(api.POST("/messages/{id}/release", { params: { path: { id } } }))
      } else {
        await unwrap(api.DELETE("/messages/{id}", { params: { path: { id } } }))
      }
    },
    onSettled: (_d, _e, { id }) => {
      void qc.invalidateQueries({ queryKey: ["message", id] })
      void qc.invalidateQueries({ queryKey: ["messages"] })
      void qc.invalidateQueries({ queryKey: ["overview"] })
    },
  })
}
