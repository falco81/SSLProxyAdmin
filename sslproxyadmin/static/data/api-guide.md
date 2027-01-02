# Preparing an API for the protection of SSLProxyAdmin

This guide is for developers of applications whose API is published through SSLProxyAdmin.
It says what the application has to do, what to hand over to the administrator of the proxy, and how to check that it works.

The protection is **positive**: the proxy gets a description of the API, lets through only what is described and refuses everything else before it reaches the application.
A path that is missing from the description does not work from the outside.

## Summary

1. The API has its own path, for example `/api/v1`, and nothing else is under it.
2. It has one way of signing in: `Authorization: Bearer …`, or a key in one header.
3. It sends and accepts JSON with the right `Content-Type`.
4. The application generates an OpenAPI description in JSON in which every path, parameter and sign-in is filled in.
5. The administrator gets that file and the filled-in form from the end of this guide.
6. Every release that changes paths comes with a new file, handed over before the release.

## What the proxy checks

| Check | Read from the file | Answer when it is wrong |
| --- | --- | --- |
| the path is in the description, for that method | `paths`, `servers` | 404 |
| method allowed at all in this API | methods used in `paths` | 405 |
| values in the path have the right form | `parameters` with `in: path` | 404 |
| a token or a key is present | `securitySchemes`, `security` | 401 |
| a Bearer token has 16 to 8192 permitted characters | | 401 |
| a JWT has a signature (`"alg": "none"` is refused) | | 401 |
| type of data of POST, PUT and PATCH | `requestBody.content` | 415 |
| JSON can be read | | 400 |
| number of values, depth of nesting | no, the administrator sets it | 400 |
| size of a request | no, the administrator sets it | 413 |

The general protection works as well: known attacks and suspicious content get 403, and too many requests are refused by limits.
An address that is blocked gets no answer at all, the connection is closed.

## What the proxy does not check

The application has to do this itself, the proxy does not replace it:

- whether a token or a key is **valid**, its expiry and its signature (the proxy only sees that it is there and has the right form),
- **permissions**: whether this user may read this order,
- fields of the body, their types, lengths and values. They should be in the description, but the proxy does not enforce them,
- names and values of parameters after `?`,
- cookies, Basic authentication, keys in the address and client certificates as a way of signing in to the API.

## What to do in the application

### Paths

- Put the API under its own prefix, best with a version: `/api/v1`. Pages, pictures, documentation and health checks belong elsewhere.
- The prefix is compared as the beginning of the text. Rules for `/api` also hold for `/api-docs`.
- Paths in the description are the ones **seen from the internet**. When a reverse proxy changes the path on the way to the application, describe the one before the change.
- Use one path segment for one value: `/orders/{id}`. A value with a slash in it, `%2F` included, is refused.
- Give every parameter in a path a type. These are checked:

| Type in the description | What passes |
| --- | --- |
| `integer` | whole number, 19 digits at most |
| `number` | number with a decimal point |
| `boolean` | `true`, `false` |
| `string` with `format: uuid` | UUID |
| `string` with `format: date` | `2027-01-31` |
| `enum` | only the listed values |
| anything else | any text without a slash, 300 characters at most |

- A slash at the end is accepted, `/orders` and `/orders/` are the same for the proxy.
- `HEAD` works only where it is described. `OPTIONS` always passes, also without signing in, so browsers can ask about CORS. The application answers it.

### Signing in

- Use one way for the whole API: `http` with `scheme: bearer` (also `oauth2` and `openIdConnect`), or `apiKey` with `in: header`.
- Operations that work **without** a sign-in, such as the sign-in itself, have to say so with `"security": []`. Otherwise the proxy answers 401 to them.
- Opaque tokens need at least 16 characters out of `A-Z a-z 0-9 . _ ~ + / = -`. Three parts separated by dots are treated as a JWT.
- Never put a token or a key into the address, it would be written to logs.

### Data

- Send `Content-Type: application/json` with every POST, PUT and PATCH that has a body. `; charset=utf-8` may follow.
- List all types that the API accepts in `requestBody.content`, including `multipart/form-data` for uploads.
- Send an empty JSON object instead of a broken or empty JSON body.
- Keep requests small: by default 1024 kB, 200 values and 10 levels of nesting. Every field and every item of a list is a value. Say when you need more.
- Long lists are better sent in parts.

### Errors

- A refused request is answered by the proxy, usually with an **HTML page**, not with your JSON. The client has to decide by the status code and must not fail on a body that is not JSON.
- Repeat only after 429, 502, 503 and 504, with growing pauses. Repeating after 400, 401, 403, 404, 405, 413 and 415 does not help and can get the address blocked.
- Send a `User-Agent` with the name and version of the client, for example `example-shop/2.4`. Requests without one or with the default name of a library can be taken for a robot.

### Behind the proxy

- The address of the visitor is in `X-Forwarded-For` and the original protocol in `X-Forwarded-Proto`. Believe these headers only when the connection comes from the address of the proxy.
- The application must not be reachable from the internet directly, past the proxy.
- Redirects and links have to use the public address and https.

## The description

- OpenAPI 3.0 or 3.1, or Swagger 2.0, in **JSON**, one file. YAML has to be converted:

```bash
npx js-yaml openapi.yaml > openapi.json
```

- `servers` has the public address with the prefix as its **first** item. The proxy recognizes the website by it. When it does not match, the administrator chooses the website by hand.
- References (`$ref`) have to point inside the file. References to other files and addresses are not read.
- At most 2000 operations.
- No secrets, internal addresses or examples with real data.

### Example

```json
{
  "openapi": "3.0.3",
  "info": { "title": "Example Shop", "version": "1.4.0" },
  "servers": [{ "url": "https://api.example.com/api/v1" }],
  "security": [{ "token": [] }],
  "paths": {
    "/login": {
      "post": {
        "summary": "Returns a token",
        "security": [],
        "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Login" } } } },
        "responses": { "200": { "description": "Token" }, "401": { "description": "Wrong name or password" } }
      }
    },
    "/orders": {
      "get": {
        "summary": "List of orders",
        "parameters": [{ "name": "page", "in": "query", "schema": { "type": "integer", "minimum": 1 } }],
        "responses": { "200": { "description": "Orders" } }
      },
      "post": {
        "summary": "New order",
        "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Order" } } } },
        "responses": { "201": { "description": "Created" } }
      }
    },
    "/orders/{id}": {
      "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "integer" } }],
      "get": { "summary": "One order", "responses": { "200": { "description": "Order" }, "404": { "description": "Not found" } } },
      "delete": { "summary": "Cancels an order", "responses": { "204": { "description": "Cancelled" } } }
    }
  },
  "components": {
    "securitySchemes": { "token": { "type": "http", "scheme": "bearer", "bearerFormat": "JWT" } },
    "schemas": {
      "Login": { "type": "object", "required": ["name", "password"], "properties": { "name": { "type": "string", "maxLength": 100 }, "password": { "type": "string", "maxLength": 200 } } },
      "Order": { "type": "object", "required": ["customer", "items"], "properties": { "customer": { "type": "integer" }, "items": { "type": "array", "maxItems": 50, "items": { "type": "object", "properties": { "sku": { "type": "string" }, "count": { "type": "integer" } } } } } }
    }
  }
}
```

For a key in a header the scheme is:

```text
"securitySchemes": { "key": { "type": "apiKey", "in": "header", "name": "X-API-Key" } }
```

### Where to get it

Most frameworks generate it from the code, which is better than writing it by hand: FastAPI, ASP.NET Core, Spring Boot (springdoc), NestJS, Django REST Framework (drf-spectacular), Laravel and Go have built-in support or a common package for it.
Check in the result that `servers` has the public address, that parameters in paths have types, and that `security` is right. These three are missing most often.
Do not publish the description itself on the internet unless the API is meant for the public.

## What to hand over

1. The file `openapi.json`.
2. This form:

```text
Application and version:
Public address of the API (https://name/path):
Way of signing in:            Bearer token / key in the header ________
Operations without sign-in:
Types of sent data:           application/json
Largest request in kB:        1024
Most values in a request:     200
Deepest nesting:              10
Who uses it:                  browsers / mobile application / servers (addresses: ________)
Countries it is used from:
Most requests per second from one address:
Contact of the developers:
```

Never send passwords, keys or tokens with it. The proxy does not need them.

## Import on the proxy

1. **WAF and IPS, API, Import a description**, choose the file.
2. Check the website. It is filled in when one of its names is in `servers`, otherwise choose it. It can always be changed by hand.
3. Check the path, the way of signing in, and the operations marked **for everybody**. Set the sizes from the form.
4. Save. The rules work only when the WAF of the website blocks. For a new API set the website to only record first, look at the log for a few days, then turn on blocking.
5. A new version of the file is imported the same way. It replaces the description with the same path and shows how many paths are new and how many are gone.

## Check

Replace the address and the token. Expected answers are for the example above.

```bash
API=https://api.example.com/api/v1
TOKEN=put-a-valid-token-here
code() { curl -s -o /dev/null -w '%{http_code}\n' -A 'example-check/1.0' "$@"; }

code -H "Authorization: Bearer $TOKEN" "$API/orders"                       # 200
code "$API/orders"                                                         # 401, no token
code -H "Authorization: Bearer $TOKEN" "$API/orders/abc"                   # 404, not a number
code -H "Authorization: Bearer $TOKEN" "$API/internal"                     # 404, not described
code -H "Authorization: Bearer $TOKEN" -X PATCH -H 'Content-Type: application/json' -d '{}' "$API/orders/1"   # 405
code -H "Authorization: Bearer $TOKEN" -d 'a=1' "$API/orders"              # 415, not JSON
code -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{"a":' "$API/orders"           # 400
code -H 'Content-Type: application/json' -d '{"name":"x","password":"x"}' "$API/login"                        # the application answers
```

When something right is refused, the reason is in **WAF and IPS, Log** on the proxy. Messages of these rules start with `API:`. Send the administrator the time, the method and the path, not the token.
