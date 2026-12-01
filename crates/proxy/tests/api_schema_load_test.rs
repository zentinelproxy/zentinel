//! Loading an `api-schema` OpenAPI document: `$ref` into `components`,
//! templated paths, `requestBody.required`, inline `schema-content`, and
//! documents that cannot be read or compiled.

use std::io::Write;
use zentinel_config::ApiSchemaConfig;
use zentinel_proxy::SchemaValidator;

fn config(
    schema_file: Option<std::path::PathBuf>,
    schema_content: Option<&str>,
) -> ApiSchemaConfig {
    ApiSchemaConfig {
        schema_file,
        schema_content: schema_content.map(str::to_string),
        request_schema: None,
        response_schema: None,
        validate_requests: true,
        validate_responses: false,
        strict_mode: false,
    }
}

fn cfg_file(spec: &str, ext: &str) -> (tempfile::TempDir, ApiSchemaConfig) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(format!("openapi.{ext}"));
    std::fs::File::create(&path)
        .unwrap()
        .write_all(spec.as_bytes())
        .unwrap();
    (dir, config(Some(path), None))
}

fn request(method: &str, path: &str) -> http::Request<()> {
    http::Request::builder()
        .method(method)
        .uri(path)
        .body(())
        .unwrap()
}

async fn check(v: &SchemaValidator, method: &str, path: &str, body: &str) -> anyhow::Result<()> {
    v.validate_request(&request(method, path), body.as_bytes(), path, "t")
        .await
}

const REF_SPEC: &str = r##"{
  "openapi": "3.0.0",
  "paths": {
    "/users": { "post": {
      "requestBody": { "required": true, "content": { "application/json": {
        "schema": { "$ref": "#/components/schemas/User" } } } },
      "responses": { "200": { "description": "ok" } } } },
    "/users/{id}": { "put": {
      "requestBody": { "required": true, "content": { "application/json": {
        "schema": { "type": "object", "required": ["name"],
                    "properties": { "name": { "type": "string" } },
                    "additionalProperties": false } } } },
      "responses": { "200": { "description": "ok" } } } },
    "/users/me": { "put": {
      "requestBody": { "content": { "application/json": {
        "schema": { "type": "object", "required": ["nickname"] } } } },
      "responses": { "200": { "description": "ok" } } } },
    "/groups": { "post": {
      "requestBody": { "$ref": "#/components/requestBodies/Group" },
      "responses": { "200": { "description": "ok" } } } }
  },
  "components": {
    "schemas": {
      "User": {
        "type": "object", "required": ["name"],
        "properties": { "name": { "type": "string" },
                        "address": { "$ref": "#/components/schemas/Address" } },
        "additionalProperties": false },
      "Address": { "type": "object", "required": ["city"] }
    },
    "requestBodies": {
      "Group": { "required": true, "content": { "application/json": {
        "schema": { "type": "object", "required": ["title"] } } } }
    }
  }
}"##;

/// A `$ref` into `components` validates: a valid body passes, an invalid one
/// is refused, including through a nested `$ref`.
#[tokio::test]
async fn ref_to_components_validates() {
    let (_d, cfg) = cfg_file(REF_SPEC, "json");
    let v = SchemaValidator::new(cfg).expect("validator builds");
    check(&v, "POST", "/users", r#"{"name":"a"}"#)
        .await
        .expect("valid body is accepted");
    check(
        &v,
        "POST",
        "/users",
        r#"{"name":"a","address":{"city":"x"}}"#,
    )
    .await
    .expect("valid nested body is accepted");
    assert!(check(&v, "POST", "/users", r#"{"admin":true}"#)
        .await
        .is_err());
    assert!(
        check(&v, "POST", "/users", r#"{"name":"a","address":{}}"#)
            .await
            .is_err(),
        "nested $ref not applied"
    );
}

/// A `requestBody` given as a `$ref` to `components/requestBodies` applies.
#[tokio::test]
async fn request_body_ref_applies() {
    let (_d, cfg) = cfg_file(REF_SPEC, "json");
    let v = SchemaValidator::new(cfg).unwrap();
    check(&v, "POST", "/groups", r#"{"title":"t"}"#)
        .await
        .unwrap();
    assert!(check(&v, "POST", "/groups", r#"{}"#).await.is_err());
    assert!(check(&v, "POST", "/groups", "").await.is_err());
}

/// A templated path (`/users/{id}`) applies to `/users/42`; a literal path
/// (`/users/me`) takes precedence over it.
#[tokio::test]
async fn templated_path_is_validated() {
    let (_d, cfg) = cfg_file(REF_SPEC, "json");
    let v = SchemaValidator::new(cfg).unwrap();
    assert!(
        check(&v, "PUT", "/users/42", r#"{"admin":true}"#)
            .await
            .is_err(),
        "invalid body on templated path accepted"
    );
    check(&v, "PUT", "/users/42", r#"{"name":"a"}"#)
        .await
        .unwrap();
    // `/users/me` has its own schema.
    check(&v, "PUT", "/users/me", r#"{"nickname":"n"}"#)
        .await
        .unwrap();
    assert!(check(&v, "PUT", "/users/me", r#"{"name":"a"}"#)
        .await
        .is_err());
    // A parameter is one segment.
    check(&v, "PUT", "/users/42/extra", r#"{"admin":true}"#)
        .await
        .expect("a path the document does not describe is not validated");
}

/// An inline OpenAPI document (`schema-content`) is enforced.
#[tokio::test]
async fn inline_schema_content_is_enforced() {
    let cfg = config(
        None,
        Some(
            r#"{"openapi":"3.0.0","paths":{"/x":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","required":["a"]}}}},"responses":{"200":{"description":"ok"}}}}}}"#,
        ),
    );
    let v = SchemaValidator::new(cfg).unwrap();
    assert!(check(&v, "POST", "/x", "{}").await.is_err());
    check(&v, "POST", "/x", r#"{"a":1}"#).await.unwrap();
}

/// Inline YAML, with unquoted status codes and a `$ref`.
#[tokio::test]
async fn inline_yaml_schema_content_is_enforced() {
    let yaml = r##"
openapi: 3.0.3
paths:
  /x:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/X'
      responses:
        200:
          description: ok
components:
  schemas:
    X:
      type: object
      required: [a]
"##;
    let v = SchemaValidator::new(config(None, Some(yaml))).unwrap();
    assert!(check(&v, "POST", "/x", "{}").await.is_err());
    check(&v, "POST", "/x", r#"{"a":1}"#).await.unwrap();
}

/// A schema file that cannot be read, or a document that does not parse or
/// compile, is an error.
#[test]
fn unusable_documents_are_errors() {
    assert!(SchemaValidator::new(config(Some("/nonexistent/openapi.json".into()), None)).is_err());
    for spec in [
        "{ not json",
        r#"{"paths":{}}"#,
        r#"{"swagger":"2.0","paths":{}}"#,
        r#"{"openapi":"3.0.0"}"#,
        r##"{"openapi":"3.0.0","paths":{"/x":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Missing"}}}}}}}}"##,
        r#"{"openapi":"3.0.0","paths":{"/x":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","minProperties":"two"}}}}}}}}"#,
    ] {
        let (_d, cfg) = cfg_file(spec, "json");
        assert!(SchemaValidator::new(cfg).is_err(), "accepted: {spec}");
        assert!(
            SchemaValidator::new(config(None, Some(spec))).is_err(),
            "accepted inline: {spec}"
        );
    }
}

/// `requestBody.required: true` refuses an empty body even when the schema
/// accepts null.
#[tokio::test]
async fn required_body_refuses_empty() {
    let spec = r#"{"openapi":"3.0.0","paths":{"/n":{"post":{"requestBody":{"required":true,"content":{"application/json":{"schema":{"type":["object","null"]}}}},"responses":{"200":{"description":"ok"}}}}}}"#;
    let (_d, cfg) = cfg_file(spec, "json");
    let v = SchemaValidator::new(cfg).unwrap();
    assert!(
        check(&v, "POST", "/n", "").await.is_err(),
        "empty body accepted although requestBody.required"
    );
}

/// Without `required` (OpenAPI's default is false), an empty body is
/// accepted without being validated as `null`; a body that is there is
/// still validated.
#[tokio::test]
async fn optional_body_accepts_empty() {
    for required in ["", r#""required":false,"#] {
        let spec = format!(
            r#"{{"openapi":"3.0.0","paths":{{"/n":{{"post":{{"requestBody":{{{required}"content":{{"application/json":{{"schema":{{"type":"object","required":["a"]}}}}}}}},"responses":{{"200":{{"description":"ok"}}}}}}}}}}}}"#
        );
        let v = SchemaValidator::new(config(None, Some(&spec))).unwrap();
        check(&v, "POST", "/n", "").await.unwrap();
        assert!(check(&v, "POST", "/n", "{}").await.is_err());
    }
}

/// The error a client gets names neither the schema file nor its directory.
#[tokio::test]
async fn validation_errors_do_not_name_the_schema_file() {
    let (dir, cfg) = cfg_file(REF_SPEC, "json");
    let v = SchemaValidator::new(cfg).unwrap();
    let dir = dir.path().display().to_string();
    for body in [r#"{"admin":true}"#, "{ not json", ""] {
        let err = check(&v, "POST", "/users", body).await.unwrap_err();
        let text = format!("{err:#}");
        assert!(!text.contains(&dir), "{text}");
        assert!(!text.contains("openapi.json"), "{text}");
    }
}
