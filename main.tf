locals {
  # Lambda unpacks a layer into /opt.
  certificates_directory = "/opt/certificates"

  # Whether there are any is not secret, and keeps the environment readable in a plan.
  has_intermediates = nonsensitive(trimspace(var.intermediate_certificates) != "")

  # An empty option counts as not set, and one that is not set stays out of the environment.
  ownership_settings = {
    for name, value in {
      AUTH_DDB_TABLE = var.auth_ddb_table
      AUTH_DDB_INDEX = var.auth_ddb_index
    } : name => value if value != null && value != ""
  }
}

data "archive_file" "package" {
  type             = "zip"
  output_path      = "${path.root}/.terraform/${var.function_name}.zip"
  output_file_mode = "0755"

  source_file = coalesce(
    var.binary_path,
    "${path.module}/bin/${var.architecture}/bootstrap",
  )
}

# An archive of their own, so that the certificates leave the binary's archive unchanged.
data "archive_file" "certificates" {
  type             = "zip"
  output_path      = "${path.root}/.terraform/${var.function_name}-certificates.zip"
  output_file_mode = "0644"

  source {
    filename = "certificates/ca.pem"
    content  = var.ca_certificates
  }

  dynamic "source" {
    for_each = local.has_intermediates ? [1] : []

    content {
      filename = "certificates/intermediates.pem"
      content  = var.intermediate_certificates
    }
  }
}

resource "aws_lambda_layer_version" "certificates" {
  layer_name       = "${var.function_name}-certificates"
  filename         = data.archive_file.certificates.output_path
  source_code_hash = data.archive_file.certificates.output_base64sha256
}

resource "aws_lambda_function" "this" {
  function_name    = var.function_name
  role             = aws_iam_role.this.arn
  filename         = data.archive_file.package.output_path
  source_code_hash = data.archive_file.package.output_base64sha256
  runtime          = "provided.al2023"
  handler          = "bootstrap"
  architectures    = [var.architecture]
  memory_size      = var.memory_size
  timeout          = var.timeout
  publish          = var.publish
  tags             = var.tags
  layers           = [aws_lambda_layer_version.certificates.arn]

  environment {
    variables = merge(
      {
        CA_PATHNAME        = "${local.certificates_directory}/ca.pem"
        INTERMEDIATE_PATHS = local.has_intermediates ? "${local.certificates_directory}/intermediates.pem" : ""
        AUTH_DDB_HASH_KEY  = var.auth_ddb_hash_key
        AUTH_DDB_RANGE_KEY = var.auth_ddb_range_key
      },
      local.ownership_settings,
    )
  }

  # Without the log group in place first, Lambda creates one that never expires.
  depends_on = [
    aws_cloudwatch_log_group.this,
    aws_iam_role_policy.logs,
  ]

  lifecycle {
    # A validation of one variable cannot look at the other before Terraform 1.9.
    precondition {
      condition     = length(local.ownership_settings) != 1
      error_message = "auth_ddb_table and auth_ddb_index must be set together."
    }
  }
}

resource "aws_lambda_alias" "live" {
  count = var.publish ? 1 : 0

  name             = "live"
  function_name    = aws_lambda_function.this.function_name
  function_version = aws_lambda_function.this.version
}

resource "aws_cloudwatch_log_group" "this" {
  name              = "/aws/lambda/${var.function_name}"
  retention_in_days = var.log_retention_days
  tags              = var.tags
}
