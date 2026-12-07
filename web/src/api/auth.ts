import * as React from "react"
import { keepPreviousData, useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query"

import { api, unwrap, type AuditQuery, type Me, type Role } from "./client"

/** What the console lets a user do; the server checks the same on every request. */
export type Permission = "operate" | "audit" | "admin"

const NEED: Record<Permission, Role> = { operate: "operator", audit: "operator", admin: "admin" }
const LEVEL: Record<Role, number> = { observer: 1, operator: 2, admin: 3 }

export function allowed(me: Me | undefined, p: Permission): boolean {
  return !!me && LEVEL[me.role] >= LEVEL[NEED[p]]
}

/** The signed-in user (a synthetic administrator without login) and what they may do. */
export function useMe() {
  const query = useQuery({
    queryKey: ["me"],
    queryFn: ({ signal }) => unwrap(api.GET("/auth/me", { signal })),
    staleTime: Infinity,
    retry: false,
  })
  const me = query.data
  const can = React.useCallback((p: Permission) => allowed(me, p), [me])
  return { me, can, query }
}

export function useLogin() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (body: { name: string; password: string }) => unwrap(api.POST("/auth/login", { body })),
    onSuccess: (me) => {
      qc.clear()
      qc.setQueryData(["me"], me)
    },
  })
}

export function useLogout() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => unwrap(api.POST("/auth/logout")),
    onSettled: () => qc.clear(),
  })
}

export function useChangePassword() {
  return useMutation({
    mutationFn: (body: { current_password: string; new_password: string }) =>
      unwrap(api.POST("/auth/password", { body })),
  })
}

export function useUsers() {
  return useQuery({
    queryKey: ["users"],
    queryFn: ({ signal }) => unwrap(api.GET("/users", { signal })),
  })
}

export type UserAction =
  | { kind: "create"; name: string; role: Role; password: string }
  | { kind: "role"; name: string; role: Role }
  | { kind: "disabled"; name: string; disabled: boolean }
  | { kind: "password"; name: string; password: string }
  | { kind: "delete"; name: string }

export function useUserAction() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async (a: UserAction) => {
      const path = { name: a.name }
      switch (a.kind) {
        case "create":
          return unwrap(api.POST("/users", { body: { name: a.name, role: a.role, password: a.password } }))
        case "role":
          return unwrap(api.PATCH("/users/{name}", { params: { path }, body: { role: a.role } }))
        case "disabled":
          return unwrap(api.PATCH("/users/{name}", { params: { path }, body: { disabled: a.disabled } }))
        case "password":
          return unwrap(api.POST("/users/{name}/password", { params: { path }, body: { password: a.password } }))
        case "delete":
          return unwrap(api.DELETE("/users/{name}", { params: { path } }))
      }
    },
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: ["users"] })
      void qc.invalidateQueries({ queryKey: ["audit"] })
    },
  })
}

const PAGE_SIZE = 50

export function useAudit(filter: Omit<AuditQuery, "cursor" | "limit">) {
  return useInfiniteQuery({
    queryKey: ["audit", filter],
    initialPageParam: undefined as string | undefined,
    queryFn: ({ pageParam, signal }) =>
      unwrap(api.GET("/audit", { params: { query: { ...filter, limit: PAGE_SIZE, cursor: pageParam } }, signal })),
    getNextPageParam: (last) => last.next_cursor || undefined,
    placeholderData: keepPreviousData,
  })
}
