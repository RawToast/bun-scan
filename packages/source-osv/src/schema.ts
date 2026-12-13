import type { Infer } from "@repo/validate"
import { any, array, object, optional, record, string } from "@repo/validate"

// OSV API request schema
export const OSVQuerySchema = object({
  commit: optional(string()),
  version: optional(string()),
  package: optional(
    object({
      name: string(),
      ecosystem: string(),
      purl: optional(string()),
    }),
  ),
  page_token: optional(string()),
})

// OSV affected package schema
export const OSVAffectedSchema = object({
  package: object({
    name: string(),
    ecosystem: string(),
    purl: optional(string()),
  }),
  ranges: optional(
    array(
      object({
        type: string(),
        repo: optional(string()),
        events: array(
          object({
            introduced: optional(string()),
            fixed: optional(string()),
            last_affected: optional(string()),
          }),
        ),
      }),
    ),
  ),
  versions: optional(array(string())),
  ecosystem_specific: optional(record(any())),
  database_specific: optional(record(any())),
})

// OSV vulnerability schema
export const OSVVulnerabilitySchema = object({
  id: string(),
  summary: optional(string()),
  details: optional(string()),
  modified: optional(string()),
  published: optional(string()),
  withdrawn: optional(string()),
  aliases: optional(array(string())),
  related: optional(array(string())),
  schema_version: optional(string()),
  affected: optional(array(OSVAffectedSchema)),
  references: optional(
    array(
      object({
        type: optional(string()),
        url: string(),
      }),
    ),
  ),
  database_specific: optional(record(any())),
  severity: optional(
    array(
      object({
        type: string(),
        score: string(),
      }),
    ),
  ),
  ecosystem_specific: optional(record(any())),
  credits: optional(
    array(
      object({
        name: string(),
        contact: optional(array(string())),
        type: optional(string()),
      }),
    ),
  ),
})

// OSV API response schema
export const OSVResponseSchema = object({
  vulns: optional(array(OSVVulnerabilitySchema)),
  next_page_token: optional(string()),
})

// OSV batch query schemas
export const OSVBatchQuerySchema = object({
  queries: array(OSVQuerySchema),
})

export const OSVBatchResponseSchema = object({
  results: array(
    object({
      vulns: optional(
        array(
          object({
            id: string(),
            modified: string(),
          }),
        ),
      ),
      next_page_token: optional(string()),
    }),
  ),
})

// Exported types
export type OSVQuery = Infer<typeof OSVQuerySchema>
export type OSVAffected = Infer<typeof OSVAffectedSchema>
export type OSVVulnerability = Infer<typeof OSVVulnerabilitySchema>
export type OSVResponse = Infer<typeof OSVResponseSchema>
export type OSVBatchQuery = Infer<typeof OSVBatchQuerySchema>
export type OSVBatchResponse = Infer<typeof OSVBatchResponseSchema>
export type OSVSeverity = NonNullable<OSVVulnerability["severity"]>[number]
