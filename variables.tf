variable "binary_path" {
  description = "Path to a binary of your own, named bootstrap and built for the architecture. Defaults to bin/<architecture>/bootstrap in the module's folder."
  type        = string
  default     = null
}

variable "function_name" {
  description = "Name of the function, its role and its log group. The layer with the certificates is named after it."
  type        = string
  default     = "api-gateway-authorizer"
}

variable "architecture" {
  description = "Architecture the function runs on, x86_64 or arm64. The binary must be built for it."
  type        = string
  default     = "x86_64"

  validation {
    condition     = contains(["x86_64", "arm64"], var.architecture)
    error_message = "The architecture must be x86_64 or arm64."
  }
}

variable "publish" {
  description = "Publishes a version on every change and points the alias live at it."
  type        = bool
  default     = false
}

variable "memory_size" {
  description = "Memory in MB. Lambda assigns CPU in proportion to it."
  type        = number
  default     = 256
}

variable "timeout" {
  description = "Time in seconds the function may run."
  type        = number
  default     = 10
}

variable "log_retention_days" {
  description = "Number of days the logs are kept."
  type        = number
  default     = 30
}

variable "tags" {
  description = "Tags for every resource that supports them."
  type        = map(string)
  default     = {}
}

variable "ca_certificates" {
  description = "CA certificates in PEM format."
  type        = string
  sensitive   = true
  nullable    = false

  validation {
    condition     = !can(regex("PRIVATE KEY", var.ca_certificates))
    error_message = "ca_certificates must not contain a private key."
  }

  validation {
    condition     = can(regex("-----BEGIN CERTIFICATE-----", var.ca_certificates))
    error_message = "ca_certificates must contain a certificate in PEM format."
  }
}

variable "intermediate_certificates" {
  description = "Intermediate certificates in PEM format."
  type        = string
  sensitive   = true
  default     = ""
  nullable    = false

  validation {
    condition     = !can(regex("PRIVATE KEY", var.intermediate_certificates))
    error_message = "intermediate_certificates must not contain a private key."
  }

  validation {
    condition     = trimspace(var.intermediate_certificates) == "" || can(regex("-----BEGIN CERTIFICATE-----", var.intermediate_certificates))
    error_message = "intermediate_certificates must be blank or contain a certificate in PEM format."
  }
}

variable "auth_ddb_table" {
  description = "DynamoDB table with the ownerships; needed for routes with an oid."
  type        = string
  default     = null
}

variable "auth_ddb_index" {
  description = "Index of that table to query."
  type        = string
  default     = null
}

variable "auth_ddb_hash_key" {
  description = "Key of the index that holds the object."
  type        = string
  default     = "objectIdentity"
  nullable    = false

  validation {
    condition     = var.auth_ddb_hash_key != ""
    error_message = "auth_ddb_hash_key must not be empty."
  }
}

variable "auth_ddb_range_key" {
  description = "Key of the index that holds the user."
  type        = string
  default     = "securityIdentity"
  nullable    = false

  validation {
    condition     = var.auth_ddb_range_key != ""
    error_message = "auth_ddb_range_key must not be empty."
  }
}
