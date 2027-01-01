# AWS API Gateway authorizer

A Terraform module for a Lambda authorizer for API Gateway REST APIs, which verifies requests
signed with a client certificate. This release contains everything it needs; there is nothing to
build.

| File | Contents |
|---|---|
| `*.tf` | The Terraform module |
| `bin/x86_64/bootstrap` | The binary for `x86_64` |
| `bin/arm64/bootstrap` | The binary for `arm64` |

### Use

Add the module to your Terraform project, with the location of this release as `source`:

```hcl
module "authorizer" {
  source = "s3::https://s3.eu-west-1.amazonaws.com/example-releases/aws-api-gateway-authorizer/1.2.3/aws-api-gateway-authorizer-1.2.3.zip"

  ca_certificates = file("${path.module}/ca.pem")
  auth_ddb_table  = "ownerships"
  auth_ddb_index  = "objects"
  architecture    = "arm64"
  publish         = true
}
```

Then run `terraform init`, which downloads and unpacks the release. With `s3::`, it needs AWS
credentials with `s3:GetObject` on the file. Leave `s3::` out when the file is readable without
credentials.

Only `ca_certificates` is required. The module selects the binary for `architecture`, which is
`x86_64` by default. All options are described in `variables.tf`, and all outputs in
`outputs.tf`.

The module zips the binary while planning, so run plan and apply in the same working directory.

### Permissions

The module's role may only write its own logs. Allow it to read your routes and ownerships:

```hcl
resource "aws_iam_role_policy" "authorization" {
  name = "authorization"
  role = module.authorizer.role_name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "ssm:GetParameter"
        Resource = "arn:aws:ssm:eu-west-1:123456789012:parameter/api-gateway/${aws_api_gateway_rest_api.this.id}/routes/*"
      },
      {
        Effect   = "Allow"
        Action   = "dynamodb:Query"
        Resource = "arn:aws:dynamodb:eu-west-1:123456789012:table/ownerships/index/objects"
      },
    ]
  })
}
```

And allow API Gateway to invoke the function. The `qualifier` is required when `publish` is
`true`, and has no effect otherwise:

```hcl
resource "aws_lambda_permission" "api_gateway" {
  action        = "lambda:InvokeFunction"
  function_name = module.authorizer.function_name
  qualifier     = module.authorizer.alias_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_api_gateway_rest_api.this.execution_arn}/authorizers/*"
}
```

Use `module.authorizer.invoke_arn` as the `authorizerUri` of an authorizer of type `request`,
with a TTL of `0` and without an identity source. The request, the routes and a complete API
Gateway example are described in the README of the repository.

Before you use it, read Security in that README: it lists what you have to secure yourself. Coming
from an earlier version of the authorizer? Read Switching there first.

### Upgrade

Change the version in the `source` URL, where it appears twice, and run `terraform init` again.
