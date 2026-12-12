/**
 * npm Audit API Schemas
 * Fixed for actual npm bulk API response format
 */

import type { Infer } from "@repo/validate"
import {
  array,
  boolean,
  enumeration,
  nullable,
  number,
  object,
  optional,
  record,
  string,
  union,
} from "@repo/validate"

/**
 * npm Audit Bulk Request Schema
 * Format: { "package-name": ["version1", "version2"], ... }
 */
export const NpmAuditRequestSchema = record(array(string()))

/**
 * npm Advisory Schema
 * Represents a single security advisory from npm registry
 */
export const NpmAdvisorySchema = object({
  /** Advisory ID (e.g., "GHSA-xxxx-xxxx-xxxx" or numeric ID) */
  id: union([string(), number()]),

  /** Advisory title/name */
  title: string(),

  /** Package name */
  name: optional(string()),

  /** Module name (deprecated, use name) */
  module_name: optional(string()),

  /** Severity level */
  severity: enumeration(["critical", "high", "moderate", "low", "info"]),

  /** Vulnerable version ranges */
  vulnerable_versions: string(),

  /** Patched versions */
  patched_versions: optional(string()),

  /** Advisory URL */
  url: string(),

  /** Detailed overview */
  overview: optional(string()),

  /** Recommendation */
  recommendation: optional(string()),

  /** References */
  references: optional(string()),

  /** Access (e.g., "public", "private") */
  access: optional(string()),

  /** CWE(s) */
  cwe: optional(union([string(), array(string())])),

  /** CVE(s) */
  cves: optional(array(string())),

  /** CVSS score - vectorString can be null */
  cvss: optional(
    object({
      score: number(),
      vectorString: optional(nullable(string())),
    }),
  ),

  /** Affected package versions */
  findings: optional(
    array(
      object({
        version: string(),
        paths: array(string()),
      }),
    ),
  ),

  /** Creation time */
  created: optional(string()),

  /** Update time */
  updated: optional(string()),

  /** Deleted flag */
  deleted: optional(boolean()),

  /** GitHub Advisory ID */
  github_advisory_id: optional(string()),
})

/**
 * npm Audit Bulk Response Schema
 * FIX: The response is a record of package name -> advisory array
 * NOT advisory ID -> advisory object as incorrectly assumed before
 */
export const NpmAuditResponseSchema = record(array(NpmAdvisorySchema))

// Exported types
export type NpmAuditRequest = Infer<typeof NpmAuditRequestSchema>
export type NpmAdvisory = Infer<typeof NpmAdvisorySchema>
export type NpmAuditResponse = Infer<typeof NpmAuditResponseSchema>
