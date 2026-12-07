import { keepPreviousData, useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query"

import { api, ApiError, unwrap, type BlocklistQuery, type Schemas } from "./client"

export type BlocklistInput = Schemas["BlocklistInput"]

const PAGE_SIZE = 100

export function useBlocklist(filter: Omit<BlocklistQuery, "cursor" | "limit">) {
  return useInfiniteQuery({
    queryKey: ["blocklist", "list", filter],
    initialPageParam: undefined as string | undefined,
    queryFn: ({ pageParam, signal }) =>
      unwrap(api.GET("/blocklist", { params: { query: { ...filter, limit: PAGE_SIZE, cursor: pageParam } }, signal })),
    getNextPageParam: (last) => last.next_cursor || undefined,
    placeholderData: keepPreviousData,
  })
}

export function useBlocklistEntry(id: number | undefined) {
  return useQuery({
    queryKey: ["blocklist", "entry", id],
    queryFn: ({ signal }) => unwrap(api.GET("/blocklist/{id}", { params: { path: { id: id ?? 0 } }, signal })),
    enabled: id !== undefined,
  })
}

/** The active entries that cover each value (addresses or domains), in order. */
export function useBlocklistLookup(values: string[]) {
  return useQuery({
    queryKey: ["blocklist", "lookup", values],
    queryFn: ({ signal }) => unwrap(api.GET("/blocklist/lookup", { params: { query: { value: values } }, signal })),
    enabled: values.length > 0,
  })
}

/** An add refused with 409: needsForce says an administrator may insist. */
export function conflictOf(e: unknown): { needsForce: boolean; entryId?: number } | undefined {
  if (!(e instanceof ApiError) || e.status !== 409) return undefined
  return { needsForce: e.body?.needs_force === true, entryId: typeof e.body?.entry_id === "number" ? e.body.entry_id : undefined }
}

export type BlocklistAction =
  | { kind: "add"; body: BlocklistInput }
  | { kind: "bulk"; body: Schemas["BlocklistBulkInput"] }
  | { kind: "edit"; id: number; body: Schemas["BlocklistPatch"] }
  | { kind: "delete"; id: number }

export function useBlocklistAction() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async (a: BlocklistAction) => {
      switch (a.kind) {
        case "add":
          return { entry: await unwrap(api.POST("/blocklist", { body: a.body })) }
        case "bulk":
          return { bulk: await unwrap(api.POST("/blocklist/bulk", { body: a.body })) }
        case "edit":
          return { entry: await unwrap(api.PATCH("/blocklist/{id}", { params: { path: { id: a.id } }, body: a.body })) }
        case "delete":
          await unwrap(api.DELETE("/blocklist/{id}", { params: { path: { id: a.id } } }))
          return {}
      }
    },
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: ["blocklist"] })
      void qc.invalidateQueries({ queryKey: ["audit"] })
    },
  })
}
