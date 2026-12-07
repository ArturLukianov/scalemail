import {
  keepPreviousData,
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query"

import { api, unwrap, type ContextState, type MessageQuery, type PostureWindow, type Schemas, type Window } from "./client"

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

export function usePluginErrors(name: string, since: Window, enabled: boolean) {
  return useQuery({
    queryKey: ["plugin-stats", "errors", name, since],
    queryFn: ({ signal }) =>
      unwrap(api.GET("/stats/plugins/{name}/errors", { params: { path: { name }, query: { since } }, signal })),
    enabled,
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

export function useOrgContext() {
  return useQuery({
    queryKey: ["context"],
    queryFn: ({ signal }) => unwrap(api.GET("/context", { signal })),
    staleTime: 60_000,
  })
}

/** Save or reset the company context; the answer replaces the cached state. */
export function useContextMutation() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async (
      action: { kind: "save"; value: Schemas["OrgContext"] } | { kind: "reset" }
    ): Promise<ContextState> =>
      action.kind === "save"
        ? unwrap(api.PUT("/context", { body: action.value }))
        : unwrap(api.DELETE("/context")),
    onSuccess: (state) => qc.setQueryData(["context"], state),
  })
}

export function useCampaigns(since: Window) {
  return useQuery({
    queryKey: ["campaigns", since],
    queryFn: ({ signal }) => unwrap(api.GET("/campaigns", { params: { query: { since } }, signal })),
    placeholderData: keepPreviousData,
    refetchInterval: 60_000,
  })
}

export function useCampaign(id: string, since: Window) {
  return useQuery({
    queryKey: ["campaigns", since, id],
    queryFn: ({ signal }) =>
      unwrap(api.GET("/campaigns/{id}", { params: { path: { id }, query: { since } }, signal })),
  })
}

/** The window problems are reported for, in the sidebar and on the overview. */
export const PROBLEMS_WINDOW: Window = "1h"

/** Plugin and feed problems, polled for the sidebar dots and the overview. */
export function useProblems() {
  return useQuery({
    queryKey: ["problems", PROBLEMS_WINDOW],
    queryFn: ({ signal }) =>
      unwrap(api.GET("/stats/problems", { params: { query: { since: PROBLEMS_WINDOW } }, signal })),
    refetchInterval: 60_000,
  })
}

/**
 * Posture state and the own domains with their family tiles. After a manual
 * run went on in the background (started at waitingSince), polled every 2 s
 * until an answer fetched since then says it is over.
 */
export function usePosture(waitingSince?: number) {
  return useQuery({
    queryKey: ["posture"],
    queryFn: ({ signal }) => unwrap(api.GET("/posture", { signal })),
    refetchInterval: (q) =>
      waitingSince !== undefined && (q.state.dataUpdatedAt <= waitingSince || q.state.data?.running) ? 2_000 : 60_000,
  })
}

export function usePostureDomain(domain: string | undefined) {
  return useQuery({
    queryKey: ["posture", "domain", domain],
    queryFn: ({ signal }) => unwrap(api.GET("/posture/{domain}", { params: { path: { domain: domain ?? "" } }, signal })),
    enabled: !!domain,
    placeholderData: keepPreviousData,
  })
}

export function usePostureReports(domain: string | undefined, since: PostureWindow, source?: string) {
  return useQuery({
    queryKey: ["posture", "reports", domain, since, source ?? ""],
    queryFn: ({ signal }) =>
      unwrap(
        api.GET("/posture/{domain}/reports", {
          params: { path: { domain: domain ?? "" }, query: { since, source } },
          signal,
        })
      ),
    enabled: !!domain,
    placeholderData: source ? undefined : keepPreviousData,
  })
}

export function usePostureReport(domain: string | undefined, id: string | undefined) {
  return useQuery({
    queryKey: ["posture", "report", domain, id],
    queryFn: ({ signal }) =>
      unwrap(api.GET("/posture/{domain}/reports/{id}", { params: { path: { domain: domain ?? "", id: id ?? "" } }, signal })),
    enabled: !!domain && !!id,
  })
}

/** The answer to a manual run: finished, still going, or refused for Retry-After seconds. */
export type PostureCheckOutcome = { kind: "done" } | { kind: "running" } | { kind: "limited"; seconds: number }

/** Runs the checks of one domain now. */
export function usePostureCheck() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async (domain: string | undefined): Promise<PostureCheckOutcome> => {
      const res = await api.POST("/posture/check", { body: domain ? { domain } : {} })
      if (res.response.status === 429) {
        const n = Number(res.response.headers.get("Retry-After"))
        return { kind: "limited", seconds: Number.isFinite(n) && n > 0 ? Math.ceil(n) : 15 }
      }
      const data = await unwrap(Promise.resolve(res))
      return res.response.status === 202 || data.running ? { kind: "running" } : { kind: "done" }
    },
    onSuccess: (o) => {
      if (o.kind !== "limited") void qc.invalidateQueries({ queryKey: ["posture"] })
    },
  })
}
