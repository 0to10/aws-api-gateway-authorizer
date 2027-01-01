# AWS API Gateway authorizer

A Lambda authorizer for API Gateway REST APIs. A client signs every request with the key of its
certificate. The function verifies the signature and the certificate, looks up what the route
requires in SSM Parameter Store, and allows or denies the request. Who owns which object is
read from DynamoDB.

The authorizer's TTL **must be 0**; see [Caching](#caching). Coming from an earlier version?
See [Switching](#switching).

### Quick start

To use a published release, which contains the binaries, see [RELEASE.md](RELEASE.md).

To use a clone of this repository, compile the binary after installing the
[build dependencies](#build):

```shell
git clone https://git.example.com/aws-api-gateway-authorizer.git
cd aws-api-gateway-authorizer

./build.sh x86_64
```

Then add the module to your Terraform project, with the relative path to your clone and the CA
your client certificates are signed by:

```hcl
module "authorizer" {
  source = "../aws-api-gateway-authorizer"

  ca_certificates = file("${path.module}/ca.pem")
}
```

The function still needs permission to read your routes and ownerships, and API Gateway to
invoke it; see [Use in API Gateway](#use-in-api-gateway) for a complete example.

### Request

The credential is the whole value of the `Authorization` header, without `Bearer`:

```
base64url(header) . base64url(certificate) [. base64url(intermediate) ...] . base64url(signature)
```

Base64url is unpadded. Certificates are DER. The header is JSON:

| Field | Type | Description |
|---|---|---|
| `alg` | string | Signed as sent. It may not contain `_`, and does not select the algorithm |
| `typ` | string | `ID`, in any case |
| `iat` | integer | When the credential was made, in seconds since the Unix epoch; signed but not checked |
| `nbf` | integer | Not valid before this time |
| `exp` | integer | Not valid after this time |

#### Signature

The signed text is:

```
{alg}_{typ}_{iat}_{nbf}_{exp}_{METHOD}_https_{host}_{path}
```

- `alg` and `typ` are written as they are in the header.
- `https` is fixed.
- `host` is the value of the `Host` header. It may not contain a `/`.
- `path` is the `path` of the API Gateway event. It has no query string, and on the default
  `execute-api` domain no stage name. For a custom domain with a base path, neither the signed
  path nor the [route name](#routes) of `/{proxy+}`, which depends on it, has been verified; test
  them before relying on them.

`Authorization` and `Host` may not occur in more than one casing, such as `Host` and `host`.

The key in the certificate decides the algorithm; `alg` does not select one. These are supported:

| Key | Signature |
|---|---|
| P-256 | ECDSA with SHA-512, in ASN.1 DER |
| P-384 | ECDSA with SHA-512, in ASN.1 DER |
| P-521 | ECDSA with SHA-512, in ASN.1 DER |

Libraries that return the two numbers of a signature side by side, such as Web Crypto, need a
conversion to DER.

#### Example

For `GET /items/1`, with the key in `user.key` and the certificate in `user.crt`:

```bash
base64url() {
  openssl base64 -A | tr '+/' '-_' | tr -d '='
}

host="abc123def4.execute-api.eu-west-1.amazonaws.com"
issued="$(date +%s)"
not_before="$((issued - 60))" # allows for clocks that differ
expires="$((issued + 300))"

header="{\"alg\":\"ES512\",\"typ\":\"ID\",\"iat\":$issued,\"nbf\":$not_before,\"exp\":$expires}"
text="ES512_ID_${issued}_${not_before}_${expires}_GET_https_${host}_/items/1"

encoded_header="$(printf '%s' "$header" | base64url)"
certificate="$(openssl x509 -in user.crt -outform DER | base64url)"
signature="$(printf '%s' "$text" | openssl dgst -sha512 -sign user.key | base64url)"

curl -H "Authorization: $encoded_header.$certificate.$signature" "https://$host/live/items/1"
```

An intermediate that is not [configured](#module-options) goes between the certificate and the
signature, encoded like the certificate.

#### Query parameters

A request without an `Authorization` header can pass the credential in the query instead. A
header that is present is final: a bad one never falls back to the query.

A credential in a URL ends up in logs and browser history. Use the header where possible, and
give a credential in the query a short `exp`.

| Parameter | Becomes | When missing |
|---|---|---|
| `X-Ten-Alg` | `alg` | `UNKNOWN` |
| `X-Ten-Issued` | `iat` | `0` |
| `X-Ten-NotBefore` | `nbf` | `0` |
| `X-Ten-Expires` | `exp` | `0`, so expired |
| `X-Ten-Certificate` | The certificate, optionally followed by `.` and intermediates | 401 |
| `X-Ten-Signature` | The signature | 401 |

`typ` is always `ID` here, so the signed text holds `ID`. Without `X-Ten-Alg` it starts with
`UNKNOWN`. A time that is not a whole number counts as `0`; a negative one gives a 401.

#### Validation

All of these must hold, otherwise the answer is 401:

1. The certificate chains to a configured CA, through the configured and the supplied
   intermediates, is valid now, and may be used for client authentication.
2. The signature is valid for the signed text.
3. `nbf` is not in the future and `exp` is not in the past. Both bounds are inclusive.
4. The certificate's subject has a `UID`. This is the user ID; the first one counts.
5. There is a `Host` without a `/`, and neither `Host` nor `Authorization` occurs in more than one
   casing.

### Routes

A route is a parameter of type `String` in SSM Parameter Store, in the region and account of the
API:

```
/api-gateway/{api-id}/routes/{uuid}
```

`uuid` is the version 5 UUID, in the URL namespace, of the resource template, such as
`/items/{id}`. For the resource `/{proxy+}` it is that of the actual path. In Terraform:

```hcl
resource "aws_ssm_parameter" "item" {
  name  = "/api-gateway/${aws_api_gateway_rest_api.this.id}/routes/${uuidv5("url", "/items/{id}")}"
  type  = "String"
  value = jsonencode({ oid = "Item|{id}" })
}
```

On an operation that uses the authorizer, a route without a parameter is denied. The value is a
JSON object, in which every option is optional:

| Option | Type | Default | Description |
|---|---|---|---|
| `scopes` | array of strings, or an object per method | `["ROLE_AUTHENTICATED"]` | Scopes the user must all have; only `ROLE_AUTHENTICATED` is granted, to every valid user |
| `oid` | string | none | Object the route is about; `{name}` is replaced by that path parameter |
| `permission` | integer, 0 to 255 | `255` with an `oid` | Permission needed on the object; `0` is granted to every valid user |

An option that is `null` counts as absent, and a placeholder without a path parameter stays as it
is. An unknown or repeated option gives a 500. The checks, in this order:

| Route | Result |
|---|---|
| `scopes` per method, and this method has no entry, nor does `ANY` | Deny |
| `scopes` per method, and this method is not one of those [listed](#scopes-per-method) | Deny |
| A scope other than `ROLE_AUTHENTICATED` | Deny |
| No `oid`, and `permission` absent or `0` | Allow |
| No `oid`, and any other `permission` | Deny |
| `oid`, and `permission` is `0` | Allow |
| `oid`, and any other or no `permission` | Allow for an owner of the object, otherwise deny |

#### Scopes per method

An empty array means the same as the default: every valid user. To require different scopes per
method, use an object. Here every valid user may read, and anything else needs `ROLE_ADMIN`:

```json
{ "scopes": { "GET": [], "ANY": ["ROLE_ADMIN"] } }
```

- The keys are `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS` and `ANY`, in capitals.
  Any other or repeated key gives a 500, and so does a value that is not an array.
- `ANY` stands for the methods listed here only. A request with another method is denied.
- The entry of a method replaces that of `ANY`; they are not combined.
- A method without an entry is denied when there is no `ANY`, so `{}` as `scopes` denies every
  method.

Nobody has `ROLE_ADMIN` yet; see [To be implemented](#to-be-implemented).

#### Ownership

A user owns an object if the index has an item with the filled-in `oid` as its hash key and
`Account#{user id}` as its range key. An owner has every permission. The names of the table, the
index and both keys are [module options](#module-options); both keys are strings.

### Response

An IAM policy for the method ARN of the request, and nothing else:

```json
{
  "principalId": "Account#example-user",
  "policyDocument": {
    "Version": "2012-10-17",
    "Statement": [
      {
        "Effect": "Allow",
        "Action": ["execute-api:Invoke"],
        "Resource": ["arn:aws:execute-api:eu-west-1:123456789012:abc123def4/live/GET/items/1"]
      }
    ]
  },
  "context": {
    "identityId": "example-user",
    "security_identity": "example-user"
  }
}
```

`Effect` is `Deny` when the request is denied. The backend reads the user ID from
`$context.authorizer.identityId` or `$context.authorizer.security_identity`.

### Response (errors)

A credential that is not valid fails with exactly `Unauthorized`, the only message for which
API Gateway returns 401. Anything that failed ends with the ID of the Lambda request:

```json
{
  "errorType": "Failed",
  "errorMessage": "the request could not be authorized (request id: 8f5ab6c2-1d3e-4f70-9a8b-2c4d6e8f0a1b)"
}
```

Every denial, rejected credential and failure is logged with the reason, in lines that start
with `request_id=`. Credentials, signatures, certificates and whole events are never logged.

#### Response codes

| Code | Reason |
|---|---|
| The backend's | The request is allowed |
| 401 | The credential is missing or not valid |
| 403 | The request is denied: no route, no scopes for the method, a scope, a permission or no ownership |
| 500 | The route or the ownership could not be read, the route definition is not valid, a route needs an ownership check without a table, or the function cannot start or may not be invoked |

### Caching

Set `authorizerResultTtlInSeconds` to `0`, and give the authorizer no identity source.

- The policy covers one request. With caching, a reused credential is denied on every other
  route, and works on its own route after it has expired.
- With the `Authorization` header as identity source, API Gateway answers requests that use the
  [query parameters](#query-parameters) with a 401 itself. Define the authorizer in OpenAPI, as
  in the [example](#use-in-api-gateway): the Terraform resource may fill in that header.

### Known limitations

- The stage, the query string, the body and the headers other than `Host` are not signed.
- A credential for one stage works on every stage with the same host, and the stages of an API
  share their routes.
- A credential can be reused for the same method and path until `exp`, and there is no upper
  limit on `exp`.
- There is no revocation: a certificate works until it expires.
- A path parameter that makes the object longer than DynamoDB's key limit gives a 500.
- With the required TTL of `0`, every request with a valid credential looks up its route in
  Parameter Store, whose throughput is limited per account and region. Above the limit, callers
  get a 500, and other users of Parameter Store in the account are affected. Consider Parameter
  Store's higher-throughput setting and throttling in API Gateway.

### To be implemented

- **Ownership per method.** `oid` applies to every method, so "everyone may read, only the owner
  may change" is not possible yet.
- **A source for the scopes of a user.** Until there is one, any scope other than
  `ROLE_AUTHENTICATED`, such as `ROLE_ADMIN`, denies everyone.

### Security

The function trusts its CA certificates and route definitions. The following is up to the
implementer.

**Secure every operation.** Every operation in the OpenAPI document needs its own `security`
entry. Without it, API Gateway never calls the authorizer and the operation is open to everyone.

**Check the method in the backend.** Scopes can differ per method, but `oid` and `permission`
apply to all of them. An owner who may read may also change or delete, unless the scopes or the
backend prevent that.

**Limit who can change access.** A route without requirements (`{}`) is open to every valid user.
Limit who may write the parameters, and who may write to the ownership table: whoever can do the
latter grants access.

**Separate placeholders.** The values of path parameters come from the caller, so with several
placeholders in an `oid`, different paths can name the same object. Use one placeholder per
`oid`, or a separator that the backend does not allow in its identifiers. With one placeholder,
the backend must check the path parameters that are left out.

**Choose the CA with care.** Every client certificate it signs for is a user, named by its
`UID`. A certificate without any extended key usage is accepted; one that is only for servers is
not. An expired CA certificate stays trusted until it is removed.

**Only pass certificates.** Certificate files may hold only `CERTIFICATE` blocks: no keys or
CRLs. Text around them is fine.

### Permissions

- `ssm:GetParameter` on `parameter/api-gateway/{api-id}/routes/*`
- `dynamodb:Query` on the ownership index, for routes with an `oid`

### Environment variables

The module sets these. An empty variable counts as not set.

| Variable | Required | Description |
|---|---|---|
| `CA_PATHNAME` | yes | PEM file with one or more CA certificates |
| `INTERMEDIATE_PATHS` | no | PEM files with intermediates, separated by commas |
| `AUTH_DDB_TABLE` | for routes with an `oid` | DynamoDB table with the ownerships |
| `AUTH_DDB_INDEX` | for routes with an `oid` | Index of that table to query; set together with the table |
| `AUTH_DDB_HASH_KEY` | no | Key with the object, `objectIdentity` by default |
| `AUTH_DDB_RANGE_KEY` | no | Key with the user, `securityIdentity` by default |

A missing or unusable certificate file stops the function at startup, with a message that names
the variable.

### Build

```shell
# Install dependencies
pip3 install ziglang
cargo install cargo-zigbuild
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl

# Build
./build.sh x86_64
./build.sh arm64
```

The binaries are stored in `bin/x86_64/bootstrap` and `bin/arm64/bootstrap`. Only the one for
the `architecture` in the [module options](#module-options) is needed.

### Test

```shell
cargo test
```

### Terraform

This repository is also a Terraform module. It creates the Lambda, a layer with the
certificates, its log group and a role that may only write to that log group.

These are up to the implementer, all shown in the example below:

- the role needs the [permissions](#permissions);
- API Gateway needs permission to invoke the function;
- the authorizer itself, of type `request`, with a TTL of `0`.

[Build](#build) the binary first. The module zips it while planning, so run plan and apply in
the same working directory. With a Git URL as `source`, set `binary_path`: the binary is not
part of the repository.

#### Module options

| Option | Type | Default | Description |
|---|---|---|---|
| `ca_certificates` | string | required | CA certificates in PEM format |
| `intermediate_certificates` | string | `""` | Intermediate certificates in PEM format |
| `auth_ddb_table` | string | `null` | DynamoDB table with the ownerships; needed for routes with an `oid` |
| `auth_ddb_index` | string | `null` | Index of that table to query; set together with `auth_ddb_table` |
| `auth_ddb_hash_key` | string | `"objectIdentity"` | Key of the index that holds the object |
| `auth_ddb_range_key` | string | `"securityIdentity"` | Key of the index that holds the user |
| `binary_path` | string | `bin/<architecture>/bootstrap` in the module's folder | Path to a binary of your own; the file must be named `bootstrap` |
| `function_name` | string | `"api-gateway-authorizer"` | Name of the function, its role and its log group; the layer is named after it |
| `architecture` | string | `"x86_64"` | `x86_64` or `arm64`; a binary set with `binary_path` must be built for it |
| `publish` | bool | `false` | Publishes a version on every change and points the alias `live` at it |
| `memory_size` | number | `256` | Memory in MB; Lambda assigns CPU in proportion to it |
| `timeout` | number | `10` | Time in seconds the function may run |
| `log_retention_days` | number | `30` | Number of days the logs are kept |
| `tags` | map(string) | `{}` | Tags for every resource that supports them |

#### Module outputs

| Output | Description |
|---|---|
| `invoke_arn` | ARN to use as the authorizer URI of API Gateway; that of the alias when `publish` is `true` |
| `function_arn` | ARN of the function |
| `function_name` | Name of the function |
| `version` | Latest published version, or `$LATEST` when `publish` is `false` |
| `alias_name` | Name of the alias, or `null` when `publish` is `false`; use it as the `qualifier` of the invoke permission |
| `role_name` | Name of the function's role, for attaching the SSM and DynamoDB permissions |

#### Use in API Gateway

This example serves `GET /items/{id}` to the owner of the item, with a mock backend, and makes
`example-user` the owner of item `1`. Put your CA certificate in `ca.pem`, and replace the
region and account.

`main.tf`:

```hcl
terraform {
  required_providers {
    archive = {
      source = "hashicorp/archive"
    }

    aws = {
      source = "hashicorp/aws"
    }
  }
}

provider "aws" {
  region = local.region
}

locals {
  region     = "eu-west-1"
  account_id = "123456789012"
}

module "authorizer" {
  source = "../aws-api-gateway-authorizer"

  ca_certificates = file("${path.module}/ca.pem")
  auth_ddb_table  = aws_dynamodb_table.ownerships.name
  auth_ddb_index  = "objects"
}

resource "aws_dynamodb_table" "ownerships" {
  name         = "ownerships"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"

  attribute {
    name = "id"
    type = "S"
  }

  attribute {
    name = "objectIdentity"
    type = "S"
  }

  attribute {
    name = "securityIdentity"
    type = "S"
  }

  global_secondary_index {
    name            = "objects"
    hash_key        = "objectIdentity"
    range_key       = "securityIdentity"
    projection_type = "KEYS_ONLY"
  }
}

resource "aws_dynamodb_table_item" "example" {
  table_name = aws_dynamodb_table.ownerships.name
  hash_key   = aws_dynamodb_table.ownerships.hash_key

  item = jsonencode({
    id               = { S = "1" }
    objectIdentity   = { S = "Item|1" }
    securityIdentity = { S = "Account#example-user" }
  })
}

resource "aws_ssm_parameter" "item" {
  name  = "/api-gateway/${aws_api_gateway_rest_api.this.id}/routes/${uuidv5("url", "/items/{id}")}"
  type  = "String"
  value = jsonencode({ oid = "Item|{id}" })
}

resource "aws_iam_role_policy" "routes" {
  name = "routes"
  role = module.authorizer.role_name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "ssm:GetParameter"
      Resource = "arn:aws:ssm:${local.region}:${local.account_id}:parameter/api-gateway/${aws_api_gateway_rest_api.this.id}/routes/*"
    }]
  })
}

resource "aws_iam_role_policy" "ownerships" {
  name = "ownerships"
  role = module.authorizer.role_name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "dynamodb:Query"
      Resource = "${aws_dynamodb_table.ownerships.arn}/index/objects"
    }]
  })
}

resource "aws_lambda_permission" "api_gateway" {
  action        = "lambda:InvokeFunction"
  function_name = module.authorizer.function_name
  qualifier     = module.authorizer.alias_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_api_gateway_rest_api.this.execution_arn}/authorizers/*"
}

resource "aws_api_gateway_rest_api" "this" {
  name = "example"

  body = templatefile("${path.module}/openapi.yaml", {
    authorizer_invoke_arn = module.authorizer.invoke_arn
  })
}

resource "aws_api_gateway_deployment" "this" {
  rest_api_id = aws_api_gateway_rest_api.this.id

  triggers = {
    body = sha1(aws_api_gateway_rest_api.this.body)
  }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_api_gateway_stage" "this" {
  rest_api_id   = aws_api_gateway_rest_api.this.id
  deployment_id = aws_api_gateway_deployment.this.id
  stage_name    = "live"
}

output "url" {
  value = "${aws_api_gateway_stage.this.invoke_url}/items/1"
}
```

`openapi.yaml`:

```yaml
openapi: "3.0.1"
info:
  title: example
  version: "1.0"
components:
  securitySchemes:
    authorizer:
      type: apiKey
      # The authorizer reads the header or the query itself. A real header name here could
      # become the identity source in API Gateway.
      name: Unused
      in: header
      x-amazon-apigateway-authtype: custom
      x-amazon-apigateway-authorizer:
        type: request
        authorizerUri: "${authorizer_invoke_arn}"
        authorizerResultTtlInSeconds: 0
paths:
  /items/{id}:
    get:
      security:
        - authorizer: []
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: string
      responses:
        "200":
          description: The user who asked
      x-amazon-apigateway-integration:
        type: mock
        requestTemplates:
          application/json: '{ "statusCode": 200 }'
        responses:
          default:
            statusCode: "200"
            responseTemplates:
              application/json: |
                { "user": "$util.escapeJavaScript($context.authorizer.identityId).replaceAll("\\'", "'")" }
```

### Switching

The signed request format and the routes are the same, except for what is listed here:

| Earlier version | Now |
|---|---|
| `auth_only` opens a route to every valid user | Dropped; a route that still has it gives a 500 |
| Unknown options in a route are ignored | They give a 500 |
| `scopes` is an array | It can also be an [object per method](#scopes-per-method) |
| `scopes` are ignored | Every scope listed is required; any other than `ROLE_AUTHENTICATED` denies |
| The policy covers all methods of the path | The policy covers the method ARN of the request |
| Signatures with a P-521 or P-256 key | P-384 as well |
| Some bad credentials crash the function | Always a 401 |
| An SSM failure or an unreadable route looks like an unknown route | Logged, and a 500 |
| A blank `UID` in the certificate is accepted | A 401 |
| A request without a `Host` header is accepted | A 401 |
| `Authorization` or `Host` in several casings is accepted, and so is a `/` in `Host` | A 401 |
| An unclosed placeholder in an `oid`, such as `Item\|{id`, is filled in | It stays as it is, so nobody owns the object and the route denies |
| A DynamoDB failure crashes the function | Logged, and a 500 |
| The names of the table, the index and the keys are fixed | They come from the `auth_ddb_*` module options |
| The `auth_ddb_*` stage variables must be set | Stage variables are not used |
| Any `alg` is accepted | An `alg` with an underscore gives a 401 |
| An unusable certificate, or another block such as a key or CRL, in a certificate file is skipped | The function stops at startup |
| A route with a `permission` but no `oid` is open to every valid user | It denies, unless the permission is `0` |

Check these first:

1. **Routes with `auth_only`.** Change them while the earlier version still runs; it treats the
   new definition the same. `{"auth_only": true}` becomes `{}`. Remove an `oid`, `permission` or
   `scopes` next to it too: the earlier version skipped them, and now they would be checked. When
   `auth_only` is `false` or `null`, remove only that.
2. **Routes with other options.** Any option other than `scopes`, `oid` and `permission` gives a
   500. Removing it keeps today's access. Correcting a misspelled name, such as `scope`, changes
   access, because the requirement then counts.
3. **Routes that list a scope other than `ROLE_AUTHENTICATED`.** They deny everyone.
   Removing the scope keeps today's access.
4. **Routes with a `permission` but no `oid`.** They deny, unless the permission is `0`.
5. **The `auth_ddb_*` options.** Set `auth_ddb_table` and `auth_ddb_index`, and the key options
   when your keys differ from the defaults. Without a table and index, a route that needs an
   ownership check gives a 500.
6. **Stage variables.** The `auth_ddb_*` ones are no longer used; set the options instead.
7. **The `alg` your clients send.** With an underscore it gives a 401.
8. **Your certificate files.** An unusable certificate or another block, such as a key or CRL,
   stops the function at startup.

Use `scopes` per method only after switching: the earlier version cannot read such a route, and
denies it.

`JWKS_STRING`, `VALID_ISSUERS`, `ENV_NAME` and `OMIT_EXP_CHECK` are no longer needed, and are
ignored when set.
