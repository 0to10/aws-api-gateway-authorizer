# The providers are mocked, so these tests need no AWS account and no compiled binary.
mock_provider "archive" {}

mock_provider "aws" {
  mock_resource "aws_cloudwatch_log_group" {
    defaults = {
      arn = "arn:aws:logs:eu-west-1:000000000000:log-group:example"
    }
  }

  mock_resource "aws_iam_role" {
    defaults = {
      arn = "arn:aws:iam::000000000000:role/example"
    }
  }

  mock_resource "aws_lambda_layer_version" {
    defaults = {
      arn = "arn:aws:lambda:eu-west-1:000000000000:layer:example:1"
    }
  }
}

# Only the markers matter to the module.
variables {
  ca_certificates = "-----BEGIN CERTIFICATE-----\nexample\n-----END CERTIFICATE-----\n"
}

run "uses_the_defaults" {
  command = plan

  assert {
    condition     = endswith(data.archive_file.package.source_file, "/bin/x86_64/bootstrap")
    error_message = "The binary should default to the build output in the module's folder."
  }

  assert {
    condition     = aws_lambda_function.this.function_name == "api-gateway-authorizer"
    error_message = "The function should be named api-gateway-authorizer."
  }

  assert {
    condition     = aws_lambda_function.this.memory_size == 256 && aws_lambda_function.this.timeout == 10
    error_message = "The function should default to 256 MB and 10 seconds."
  }

  assert {
    condition     = aws_cloudwatch_log_group.this.retention_in_days == 30
    error_message = "The logs should be kept for 30 days."
  }
}

run "matches_the_binary" {
  command = plan

  assert {
    condition     = aws_lambda_function.this.runtime == "provided.al2023" && aws_lambda_function.this.handler == "bootstrap"
    error_message = "The function should run the bootstrap binary on the custom runtime."
  }

  assert {
    condition     = aws_lambda_function.this.architectures[0] == "x86_64"
    error_message = "The architecture should match the build target."
  }
}

run "applies_the_options" {
  command = plan

  variables {
    binary_path        = "/builds/bootstrap"
    function_name      = "example"
    memory_size        = 512
    timeout            = 20
    log_retention_days = 7
    tags               = { team = "example" }
  }

  assert {
    condition     = data.archive_file.package.source_file == "/builds/bootstrap"
    error_message = "binary_path should replace the default binary."
  }

  assert {
    condition     = aws_lambda_function.this.function_name == "example" && aws_iam_role.this.name == "example"
    error_message = "function_name should name the function and its role."
  }

  assert {
    condition     = aws_cloudwatch_log_group.this.name == "/aws/lambda/example"
    error_message = "The log group should be the one Lambda writes to."
  }

  assert {
    condition     = aws_lambda_layer_version.certificates.layer_name == "example-certificates"
    error_message = "function_name should name the layer."
  }

  assert {
    condition     = aws_lambda_function.this.memory_size == 512 && aws_lambda_function.this.timeout == 20
    error_message = "memory_size and timeout should reach the function."
  }

  assert {
    condition     = aws_cloudwatch_log_group.this.retention_in_days == 7
    error_message = "log_retention_days should reach the log group."
  }

  assert {
    condition = alltrue([
      for tags in [aws_lambda_function.this.tags, aws_iam_role.this.tags, aws_cloudwatch_log_group.this.tags] :
      tags["team"] == "example"
    ])
    error_message = "The tags should reach the function, its role and its log group."
  }
}

run "may_only_write_to_its_own_logs" {
  assert {
    condition     = length(jsondecode(aws_iam_role_policy.logs.policy).Statement) == 1
    error_message = "The role should have no permissions besides logging."
  }

  assert {
    condition     = jsondecode(aws_iam_role_policy.logs.policy).Statement[0].Resource == "${aws_cloudwatch_log_group.this.arn}:*"
    error_message = "The role should only write to the function's log group."
  }

  assert {
    condition     = output.function_name == "api-gateway-authorizer" && output.role_name == "api-gateway-authorizer"
    error_message = "The outputs should name the function and its role."
  }
}

run "runs_on_arm64_on_request" {
  command = plan

  variables {
    architecture = "arm64"
  }

  assert {
    condition     = aws_lambda_function.this.architectures[0] == "arm64"
    error_message = "architecture should reach the function."
  }

  assert {
    condition     = endswith(data.archive_file.package.source_file, "/bin/arm64/bootstrap")
    error_message = "The default binary should be the one built for the architecture."
  }
}

run "rejects_an_unknown_architecture" {
  command = plan

  variables {
    architecture = "riscv64"
  }

  expect_failures = [var.architecture]
}

run "does_not_publish_by_default" {
  assert {
    condition     = !aws_lambda_function.this.publish && length(aws_lambda_alias.live) == 0
    error_message = "No version or alias should be created by default."
  }

  assert {
    condition     = output.invoke_arn == aws_lambda_function.this.invoke_arn && output.alias_name == null
    error_message = "The outputs should point at the function itself."
  }
}

run "publishes_a_version_behind_an_alias" {
  variables {
    publish = true
  }

  assert {
    condition     = aws_lambda_function.this.publish && aws_lambda_alias.live[0].function_version == aws_lambda_function.this.version
    error_message = "The alias should point at the published version."
  }

  assert {
    condition     = output.invoke_arn == aws_lambda_alias.live[0].invoke_arn && output.alias_name == "live"
    error_message = "The outputs should point at the alias."
  }

  assert {
    condition     = output.version == aws_lambda_function.this.version
    error_message = "The published version should be an output."
  }
}

run "passes_the_certificates_in_a_layer" {
  assert {
    condition     = length(aws_lambda_function.this.layers) == 1 && aws_lambda_function.this.layers[0] == aws_lambda_layer_version.certificates.arn
    error_message = "The function should have the layer with the certificates, and no other."
  }

  assert {
    condition     = nonsensitive(join(",", [for file in data.archive_file.certificates.source : file.filename]) == "certificates/ca.pem")
    error_message = "Without intermediates, the layer should hold only the CA certificates."
  }

  assert {
    condition     = nonsensitive(one(data.archive_file.certificates.source).content == var.ca_certificates)
    error_message = "The file should hold the CA certificates."
  }

  assert {
    condition     = aws_lambda_layer_version.certificates.filename == data.archive_file.certificates.output_path && endswith(aws_lambda_layer_version.certificates.filename, "/api-gateway-authorizer-certificates.zip")
    error_message = "The layer should be made of the certificates archive, not the package."
  }

  assert {
    condition     = aws_lambda_layer_version.certificates.source_code_hash == data.archive_file.certificates.output_base64sha256
    error_message = "A changed certificate should publish a new layer version."
  }

  assert {
    condition     = aws_lambda_function.this.environment[0].variables["CA_PATHNAME"] == "/opt/certificates/ca.pem"
    error_message = "CA_PATHNAME should point at the file in the layer."
  }

  assert {
    condition     = aws_lambda_function.this.environment[0].variables["INTERMEDIATE_PATHS"] == ""
    error_message = "INTERMEDIATE_PATHS should be empty without intermediates."
  }
}

run "passes_intermediates" {
  variables {
    intermediate_certificates = "-----BEGIN CERTIFICATE-----\nintermediate\n-----END CERTIFICATE-----\n"
  }

  assert {
    condition     = aws_lambda_function.this.environment[0].variables["INTERMEDIATE_PATHS"] == "/opt/certificates/intermediates.pem"
    error_message = "INTERMEDIATE_PATHS should point at the file in the layer."
  }

  assert {
    condition = nonsensitive({ for file in data.archive_file.certificates.source : file.filename => file.content } == {
      "certificates/ca.pem"            = var.ca_certificates
      "certificates/intermediates.pem" = var.intermediate_certificates
    })
    error_message = "The layer should hold the CA certificates and the intermediates."
  }
}

run "treats_blank_intermediates_as_not_set" {
  variables {
    intermediate_certificates = " \n\t\n"
  }

  assert {
    condition     = aws_lambda_function.this.environment[0].variables["INTERMEDIATE_PATHS"] == ""
    error_message = "Blank intermediates should not be passed."
  }

  assert {
    condition     = nonsensitive(join(",", [for file in data.archive_file.certificates.source : file.filename]) == "certificates/ca.pem")
    error_message = "Blank intermediates should not be in the layer."
  }
}

run "rejects_intermediates_without_a_certificate" {
  command = plan

  variables {
    intermediate_certificates = "example"
  }

  expect_failures = [var.intermediate_certificates]
}

run "has_no_ownership_settings_by_default" {
  assert {
    condition = length(setintersection(
      keys(aws_lambda_function.this.environment[0].variables),
      ["AUTH_DDB_TABLE", "AUTH_DDB_INDEX"],
    )) == 0
    error_message = "No table or index should be passed by default."
  }
}

run "treats_an_empty_table_and_index_as_not_set" {
  variables {
    auth_ddb_table = ""
    auth_ddb_index = ""
  }

  assert {
    condition = length(setintersection(
      keys(aws_lambda_function.this.environment[0].variables),
      ["AUTH_DDB_TABLE", "AUTH_DDB_INDEX"],
    )) == 0
    error_message = "An empty table or index should not be passed."
  }
}

run "passes_the_ownership_settings" {
  variables {
    auth_ddb_table     = "example-table"
    auth_ddb_index     = "example-index"
    auth_ddb_hash_key  = "example-object"
    auth_ddb_range_key = "example-user"
  }

  assert {
    condition     = aws_lambda_function.this.environment[0].variables["AUTH_DDB_TABLE"] == "example-table"
    error_message = "auth_ddb_table should reach the function."
  }

  assert {
    condition     = aws_lambda_function.this.environment[0].variables["AUTH_DDB_INDEX"] == "example-index"
    error_message = "auth_ddb_index should reach the function."
  }

  assert {
    condition     = aws_lambda_function.this.environment[0].variables["AUTH_DDB_HASH_KEY"] == "example-object"
    error_message = "auth_ddb_hash_key should reach the function."
  }

  assert {
    condition     = aws_lambda_function.this.environment[0].variables["AUTH_DDB_RANGE_KEY"] == "example-user"
    error_message = "auth_ddb_range_key should reach the function."
  }
}

run "defaults_the_ownership_keys" {
  assert {
    condition     = aws_lambda_function.this.environment[0].variables["AUTH_DDB_HASH_KEY"] == "objectIdentity"
    error_message = "The hash key should default to objectIdentity."
  }

  assert {
    condition     = aws_lambda_function.this.environment[0].variables["AUTH_DDB_RANGE_KEY"] == "securityIdentity"
    error_message = "The range key should default to securityIdentity."
  }
}

run "rejects_empty_key_names" {
  command = plan

  variables {
    auth_ddb_hash_key  = ""
    auth_ddb_range_key = ""
  }

  expect_failures = [var.auth_ddb_hash_key, var.auth_ddb_range_key]
}

# The markers are put together here, so that a scanner does not take them for keys.
run "rejects_a_private_key" {
  command = plan

  variables {
    ca_certificates           = "-----BEGIN CERTIFICATE-----\nexample\n-----END CERTIFICATE-----\n-----BEGIN EC ${"PRIVATE"} KEY-----\n"
    intermediate_certificates = "-----BEGIN CERTIFICATE-----\nexample\n-----END CERTIFICATE-----\n-----BEGIN ENCRYPTED ${"PRIVATE"} KEY-----\n"
  }

  expect_failures = [var.ca_certificates, var.intermediate_certificates]
}

run "rejects_ca_certificates_without_a_certificate" {
  command = plan

  variables {
    ca_certificates = "example"
  }

  expect_failures = [var.ca_certificates]
}

run "rejects_a_table_without_an_index" {
  command = plan

  variables {
    auth_ddb_table = "example-table"
  }

  expect_failures = [aws_lambda_function.this]
}

run "rejects_an_index_without_a_table" {
  command = plan

  variables {
    auth_ddb_index = "example-index"
  }

  expect_failures = [aws_lambda_function.this]
}
