//! API schema validation module for Zentinel proxy
//!
//! This module provides JSON Schema validation for API routes,
//! supporting both request and response validation with OpenAPI integration.

use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use jsonschema::{Draft, Validator};
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use tracing::{debug, info, warn};

use zentinel_config::{ApiSchemaConfig, Config, ServiceType};

/// API schema validator
///
/// Everything it validates with is compiled when it is built: the inline
/// `request-schema` / `response-schema`, and the schema of every operation of
/// the OpenAPI document (`schema-file` or `schema-content`). A document or
/// schema that cannot be read or compiled is an error here, so a route never
/// runs with less validation than it was configured with.
pub struct SchemaValidator {
    /// Configuration for schema validation
    config: Arc<ApiSchemaConfig>,
    /// Compiled request schema
    request_schema: Option<Arc<Validator>>,
    /// Compiled response schema
    response_schema: Option<Arc<Validator>>,
    /// OpenAPI specification (if loaded), compiled
    openapi_spec: Option<OpenApiSpec>,
}

/// The HTTP methods an OpenAPI path item can describe.
const OPENAPI_METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

/// An OpenAPI document, compiled.
struct OpenApiSpec {
    /// Paths without parameters, by path.
    literal: HashMap<String, PathSpec>,
    /// Paths with parameters (`/users/{id}`), most specific first.
    templated: Vec<(PathTemplate, PathSpec)>,
}

/// The operations of one OpenAPI path, by lowercase method.
#[derive(Default)]
struct PathSpec {
    operations: HashMap<String, OperationSpec>,
}

/// One OpenAPI operation, compiled.
struct OperationSpec {
    /// The request body it declares, if any.
    request_body: Option<RequestBodySpec>,
    /// JSON response schemas by status code (or `default`).
    responses: HashMap<String, Arc<Validator>>,
}

/// The request body of an operation.
struct RequestBodySpec {
    /// `requestBody.required`; OpenAPI's default is `false`.
    required: bool,
    /// The schema of its JSON media type, if it has one.
    schema: Option<Arc<Validator>>,
}

/// A path with parameters, such as `/users/{id}` or `/files/{name}.json`.
struct PathTemplate {
    /// Matches a whole request path.
    pattern: regex::Regex,
    /// Segments with no parameter in them.
    literal_segments: usize,
    /// Characters outside parameters.
    literal_chars: usize,
}

impl PathTemplate {
    /// `None` when `path` has no parameter.
    fn parse(path: &str) -> Result<Option<Self>> {
        if !path.contains('{') {
            return Ok(None);
        }
        let mut pattern = String::from("^");
        let mut literal_segments = 0;
        let mut literal_chars = 0;
        for (i, segment) in path.split('/').enumerate() {
            if i > 0 {
                pattern.push('/');
            }
            if !segment.contains('{') {
                literal_segments += 1;
            }
            let mut rest = segment;
            while let Some(open) = rest.find('{') {
                let close = rest[open..]
                    .find('}')
                    .map(|c| open + c)
                    .ok_or_else(|| anyhow!("path '{path}' has an unclosed parameter"))?;
                pattern.push_str(&regex::escape(&rest[..open]));
                literal_chars += open;
                pattern.push_str("[^/]+");
                rest = &rest[close + 1..];
            }
            pattern.push_str(&regex::escape(rest));
            literal_chars += rest.len();
        }
        pattern.push('$');
        let pattern = regex::Regex::new(&pattern)
            .with_context(|| format!("path '{path}' cannot be matched"))?;
        Ok(Some(Self {
            pattern,
            literal_segments,
            literal_chars,
        }))
    }
}

impl OpenApiSpec {
    /// Compile `document`: every operation's request body schema (and, when
    /// `with_responses`, its JSON response schemas), each with the
    /// document's `components` available to `$ref`.
    fn compile(document: &Value, with_responses: bool) -> Result<Self> {
        let version = document
            .get("openapi")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("not an OpenAPI 3 document: it has no 'openapi' version"))?;
        let draft = if version.starts_with("3.0") {
            Draft::Draft7
        } else if version.starts_with("3.") {
            Draft::Draft202012
        } else {
            bail!("OpenAPI version '{version}' is not supported; use OpenAPI 3.0 or 3.1");
        };
        let paths = document
            .get("paths")
            .and_then(Value::as_object)
            .ok_or_else(|| anyhow!("the OpenAPI document has no 'paths' object"))?;
        let compiler = SpecCompiler { document, draft };

        let mut literal = HashMap::new();
        let mut templated = Vec::new();
        for (path, item) in paths {
            let item = compiler.resolve(item, &format!("path '{path}'"))?;
            let mut spec = PathSpec::default();
            for method in OPENAPI_METHODS {
                let Some(operation) = item.get(method) else {
                    continue;
                };
                let place = format!("{} {path}", method.to_uppercase());
                let operation = compiler.operation(operation, with_responses, &place)?;
                spec.operations.insert(method.to_string(), operation);
            }
            match PathTemplate::parse(path)? {
                Some(template) => templated.push((template, spec)),
                None => {
                    literal.insert(path.clone(), spec);
                }
            }
        }
        // The template with the most literal segments, then the most literal
        // characters, wins; a literal path always beats a template.
        templated.sort_by(|(a, _), (b, _)| {
            b.literal_segments
                .cmp(&a.literal_segments)
                .then(b.literal_chars.cmp(&a.literal_chars))
        });
        Ok(Self { literal, templated })
    }

    /// The operation for `method` on the request path `path`.
    fn operation(&self, path: &str, method: &str) -> Option<&OperationSpec> {
        let method = method.to_ascii_lowercase();
        let spec = self.literal.get(path).or_else(|| {
            self.templated
                .iter()
                .find(|(template, _)| template.pattern.is_match(path))
                .map(|(_, spec)| spec)
        })?;
        spec.operations.get(&method)
    }
}

/// Compiles the schemas of one OpenAPI document.
struct SpecCompiler<'a> {
    document: &'a Value,
    draft: Draft,
}

impl SpecCompiler<'_> {
    /// Follow a local `$ref` (`#/...`) of an OpenAPI object (path item,
    /// request body, response), up to a few levels.
    fn resolve<'v>(&'v self, mut value: &'v Value, place: &str) -> Result<&'v Value> {
        for _ in 0..8 {
            let Some(reference) = value.get("$ref").and_then(Value::as_str) else {
                return Ok(value);
            };
            let pointer = reference.strip_prefix('#').ok_or_else(|| {
                anyhow!(
                    "{place}: only references within the document are supported ('{reference}')"
                )
            })?;
            value = self
                .document
                .pointer(pointer)
                .ok_or_else(|| anyhow!("{place}: reference '{reference}' does not resolve"))?;
        }
        bail!("{place}: too many nested references")
    }

    fn operation(
        &self,
        operation: &Value,
        with_responses: bool,
        place: &str,
    ) -> Result<OperationSpec> {
        let request_body = match operation.get("requestBody") {
            None => None,
            Some(body) => {
                let body = self.resolve(body, &format!("{place} requestBody"))?;
                let required = match body.get("required") {
                    None => false,
                    Some(Value::Bool(required)) => *required,
                    Some(_) => bail!("{place}: requestBody 'required' is not a boolean"),
                };
                let schema = match json_media_schema(body.get("content")) {
                    Some(schema) => Some(Arc::new(
                        self.compile(schema)
                            .with_context(|| format!("{place}: request body schema"))?,
                    )),
                    None => None,
                };
                Some(RequestBodySpec { required, schema })
            }
        };

        let mut responses = HashMap::new();
        if with_responses {
            if let Some(declared) = operation.get("responses").and_then(Value::as_object) {
                for (status, response) in declared {
                    let response = self.resolve(response, &format!("{place} response {status}"))?;
                    if let Some(schema) = json_media_schema(response.get("content")) {
                        let validator = self
                            .compile(schema)
                            .with_context(|| format!("{place}: response {status} schema"))?;
                        responses.insert(status.clone(), Arc::new(validator));
                    }
                }
            }
        }
        Ok(OperationSpec {
            request_body,
            responses,
        })
    }

    /// Compile one schema of the document. It is compiled as a document of
    /// its own that also holds the OpenAPI document's `components`, so a
    /// `$ref` to `#/components/...` resolves as it would in the OpenAPI
    /// document.
    fn compile(&self, schema: &Value) -> Result<Validator> {
        let root = match (schema, self.document.get("components")) {
            (Value::Object(object), Some(components)) => {
                if object.contains_key("components") {
                    bail!("a schema with a 'components' keyword is not supported");
                }
                let mut object = object.clone();
                object.insert("components".to_string(), components.clone());
                Value::Object(object)
            }
            _ => schema.clone(),
        };
        jsonschema::options()
            .with_draft(self.draft)
            .build(&root)
            .map_err(|e| anyhow!("not a valid JSON Schema: {e}"))
    }
}

/// The schema of the JSON media type in an OpenAPI `content` map:
/// `application/json`, else the first JSON one (`application/json;...`,
/// `application/*+json`).
fn json_media_schema(content: Option<&Value>) -> Option<&Value> {
    let content = content?.as_object()?;
    let is_json = |media: &str| {
        let media = media.split(';').next().unwrap_or("").trim();
        media.eq_ignore_ascii_case("application/json") || media.ends_with("+json")
    };
    content
        .get("application/json")
        .or_else(|| {
            content
                .iter()
                .find(|(media, _)| is_json(media))
                .map(|(_, v)| v)
        })?
        .get("schema")
}

/// Parse an OpenAPI document, JSON or YAML.
fn parse_document(text: &str, yaml: bool) -> Result<Value> {
    if !yaml {
        if let Ok(value) = serde_json::from_str(text) {
            return Ok(value);
        }
    }
    let value: serde_yaml::Value =
        serde_yaml::from_str(text).map_err(|e| anyhow!("not valid JSON or YAML: {e}"))?;
    yaml_to_json(value)
}

/// A YAML value as JSON. Mapping keys that are numbers or booleans (an
/// unquoted `200:` under `responses`) become strings.
fn yaml_to_json(value: serde_yaml::Value) -> Result<Value> {
    use serde_yaml::Value as Y;
    Ok(match value {
        Y::Null => Value::Null,
        Y::Bool(b) => Value::Bool(b),
        Y::Number(n) => serde_json::to_value(&n)?,
        Y::String(s) => Value::String(s),
        Y::Sequence(items) => {
            Value::Array(items.into_iter().map(yaml_to_json).collect::<Result<_>>()?)
        }
        Y::Mapping(mapping) => {
            let mut object = Map::new();
            for (key, value) in mapping {
                let key = match key {
                    Y::String(s) => s,
                    Y::Number(n) => n.to_string(),
                    Y::Bool(b) => b.to_string(),
                    other => bail!("unsupported mapping key {other:?}"),
                };
                object.insert(key, yaml_to_json(value)?);
            }
            Value::Object(object)
        }
        Y::Tagged(tagged) => yaml_to_json(tagged.value)?,
    })
}

/// Build the schema validator of every route that has one: the API routes
/// with an `api-schema`.
///
/// Fails, naming the route, when any of them cannot be built. The proxy
/// builds them this way at startup and on reload, and `zentinel test` runs
/// it too, so a schema that cannot be read or compiled stops all three
/// rather than leaving its route without validation.
pub fn build_route_validators(config: &Config) -> Result<HashMap<String, Arc<SchemaValidator>>> {
    let mut validators = HashMap::new();
    for route in &config.routes {
        if route.service_type != ServiceType::Api {
            continue;
        }
        let Some(api_schema) = &route.api_schema else {
            continue;
        };
        let validator = SchemaValidator::new(api_schema.clone())
            .with_context(|| format!("route '{}': api-schema", route.id))?;
        validators.insert(route.id.clone(), Arc::new(validator));
    }
    Ok(validators)
}

/// Validation error response
#[derive(Debug, Serialize)]
pub struct ValidationErrorResponse {
    pub error: String,
    pub status: u16,
    pub validation_errors: Vec<ValidationErrorDetail>,
    pub request_id: String,
}

/// Individual validation error detail
#[derive(Debug, Serialize)]
pub struct ValidationErrorDetail {
    pub field: String,
    pub message: String,
    pub value: Option<Value>,
}

impl SchemaValidator {
    /// Create a new schema validator
    ///
    /// Reads and compiles the OpenAPI document (`schema-file` or
    /// `schema-content`) and the inline schemas. Any of them that cannot be
    /// read or compiled is an error.
    pub fn new(config: ApiSchemaConfig) -> Result<Self> {
        let mut validator = Self {
            config: Arc::new(config.clone()),
            request_schema: None,
            response_schema: None,
            openapi_spec: None,
        };

        let document = match (&config.schema_file, &config.schema_content) {
            (Some(_), Some(_)) => {
                bail!("schema-file and schema-content are mutually exclusive")
            }
            (Some(path), None) => Some(Self::read_openapi_file(path)?),
            (None, Some(content)) => {
                Some(parse_document(content, false).context("schema-content")?)
            }
            (None, None) => None,
        };
        if let Some(document) = document {
            let spec = OpenApiSpec::compile(&document, config.validate_responses)?;
            validator.openapi_spec = Some(spec);
        }

        // Compile request schema if provided
        if let Some(ref schema) = config.request_schema {
            validator.request_schema = Some(Arc::new(Self::compile_schema(schema)?));
        }

        // Compile response schema if provided
        if let Some(ref schema) = config.response_schema {
            validator.response_schema = Some(Arc::new(Self::compile_schema(schema)?));
        }

        Ok(validator)
    }

    /// Read and parse the OpenAPI document at `path`: YAML for a `.yaml` /
    /// `.yml` file, JSON otherwise.
    fn read_openapi_file(path: &Path) -> Result<Value> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read schema-file {}", path.display()))?;
        let yaml = path.extension().is_some_and(|e| e == "yaml" || e == "yml");
        let document = parse_document(&content, yaml)
            .with_context(|| format!("schema-file {}", path.display()))?;
        info!("Loaded OpenAPI specification from {:?}", path);
        Ok(document)
    }

    /// Compile a JSON schema
    fn compile_schema(schema: &Value) -> Result<Validator> {
        jsonschema::draft7::new(schema)
            .map_err(|e| anyhow::anyhow!("Failed to compile schema: {}", e))
    }

    /// Validate a request
    ///
    /// With an inline `request-schema`, the body (`null` when empty) is
    /// validated against it. With an OpenAPI document, the operation is found
    /// by method and path (a literal path before a templated one); an empty
    /// body is refused when its `requestBody` is `required` and accepted
    /// otherwise, and any other body is validated against the schema of the
    /// JSON media type.
    pub async fn validate_request<B>(
        &self,
        request: &Request<B>,
        body: &[u8],
        path: &str,
        request_id: &str,
    ) -> Result<()> {
        if !self.config.validate_requests {
            return Ok(());
        }

        // Parse JSON body
        let json_body: Value = if body.is_empty() {
            json!(null)
        } else {
            serde_json::from_slice(body).map_err(|e| self.create_parsing_error(e, request_id))?
        };

        if let Some(ref request_schema) = self.request_schema {
            return self.validate_against_schema(request_schema, &json_body, request_id);
        }
        let Some(ref spec) = self.openapi_spec else {
            // No schema configured
            return Ok(());
        };
        let Some(request_body) = spec
            .operation(path, request.method().as_str())
            .and_then(|operation| operation.request_body.as_ref())
        else {
            debug!("No schema found for {} {}", request.method(), path);
            return Ok(());
        };
        if body.is_empty() {
            if request_body.required {
                return Err(self.create_validation_error(
                    vec![ValidationErrorDetail {
                        field: "$".to_string(),
                        message: "a request body is required".to_string(),
                        value: None,
                    }],
                    request_id,
                ));
            }
            return Ok(());
        }
        match request_body.schema {
            Some(ref schema) => self.validate_against_schema(schema, &json_body, request_id),
            None => Ok(()),
        }
    }

    /// Validate a response
    pub async fn validate_response(
        &self,
        status: StatusCode,
        body: &[u8],
        path: &str,
        method: &str,
        request_id: &str,
    ) -> Result<()> {
        if !self.config.validate_responses {
            return Ok(());
        }

        // Parse JSON body
        let json_body: Value = if body.is_empty() {
            json!(null)
        } else {
            serde_json::from_slice(body).map_err(|e| self.create_parsing_error(e, request_id))?
        };

        // Get the appropriate schema
        let schema = if let Some(ref response_schema) = self.response_schema {
            response_schema
        } else if let Some(ref spec) = self.openapi_spec {
            // Exact status code first, then default
            let found = spec.operation(path, method).and_then(|operation| {
                operation
                    .responses
                    .get(&status.as_u16().to_string())
                    .or_else(|| operation.responses.get("default"))
            });
            match found {
                Some(schema) => schema,
                None => {
                    debug!(
                        "No schema found for {} {} response {}",
                        method, path, status
                    );
                    return Ok(());
                }
            }
        } else {
            // No schema configured
            return Ok(());
        };

        // Validate against schema
        self.validate_against_schema(schema, &json_body, request_id)?;

        Ok(())
    }

    /// Validate JSON against a schema
    fn validate_against_schema(
        &self,
        schema: &Validator,
        instance: &Value,
        request_id: &str,
    ) -> Result<()> {
        let validation_errors: Vec<ValidationErrorDetail> = schema
            .iter_errors(instance)
            .map(|error| self.format_validation_error(&error, instance))
            .collect();

        if !validation_errors.is_empty() {
            return Err(self.create_validation_error(validation_errors, request_id));
        }

        // Additional strict mode checks
        if self.config.strict_mode {
            self.strict_mode_checks(schema, instance, request_id)?;
        }

        Ok(())
    }

    /// Format a validation error
    fn format_validation_error(
        &self,
        error: &jsonschema::ValidationError,
        instance: &Value,
    ) -> ValidationErrorDetail {
        let field = error.instance_path().to_string();
        let field = if field.is_empty() {
            "$".to_string()
        } else {
            field
        };

        let value = error
            .instance_path()
            .iter()
            .fold(Some(instance), |acc: Option<&Value>, segment| {
                acc.and_then(|v| match segment {
                    jsonschema::paths::LocationSegment::Property(prop) => v.get(prop.as_ref()),
                    jsonschema::paths::LocationSegment::Index(idx) => v.get(idx),
                })
            })
            .cloned();

        ValidationErrorDetail {
            field,
            message: error.to_string(),
            value,
        }
    }

    /// Perform strict mode checks
    fn strict_mode_checks(
        &self,
        _schema: &Validator,
        instance: &Value,
        _request_id: &str,
    ) -> Result<()> {
        // Check for null values
        if self.has_null_values(instance) {
            warn!("Strict mode: Found null values in JSON");
        }

        // Check for empty strings
        if self.has_empty_strings(instance) {
            warn!("Strict mode: Found empty strings in JSON");
        }

        Ok(())
    }

    /// Check if JSON contains null values
    fn has_null_values(&self, value: &Value) -> bool {
        match value {
            Value::Null => true,
            Value::Array(arr) => arr.iter().any(|v| self.has_null_values(v)),
            Value::Object(obj) => obj.values().any(|v| self.has_null_values(v)),
            _ => false,
        }
    }

    /// Check if JSON contains empty strings
    fn has_empty_strings(&self, value: &Value) -> bool {
        match value {
            Value::String(s) if s.is_empty() => true,
            Value::Array(arr) => arr.iter().any(|v| self.has_empty_strings(v)),
            Value::Object(obj) => obj.values().any(|v| self.has_empty_strings(v)),
            _ => false,
        }
    }

    /// Create a parsing error response
    fn create_parsing_error(&self, error: serde_json::Error, request_id: &str) -> anyhow::Error {
        let error_response = ValidationErrorResponse {
            error: "Invalid JSON".to_string(),
            status: 400,
            validation_errors: vec![ValidationErrorDetail {
                field: "$".to_string(),
                message: error.to_string(),
                value: None,
            }],
            request_id: request_id.to_string(),
        };

        anyhow::anyhow!(serde_json::to_string(&error_response)
            .unwrap_or_else(|_| { format!("JSON parsing error: {}", error) }))
    }

    /// Create a validation error response
    fn create_validation_error(
        &self,
        errors: Vec<ValidationErrorDetail>,
        request_id: &str,
    ) -> anyhow::Error {
        let error_response = ValidationErrorResponse {
            error: "Validation failed".to_string(),
            status: 400,
            validation_errors: errors,
            request_id: request_id.to_string(),
        };

        anyhow::anyhow!(serde_json::to_string(&error_response)
            .unwrap_or_else(|_| { "Validation failed".to_string() }))
    }

    /// Generate validation error response
    pub fn generate_error_response(
        &self,
        errors: Vec<ValidationErrorDetail>,
        request_id: &str,
    ) -> Response<Full<Bytes>> {
        let error_response = ValidationErrorResponse {
            error: "Validation failed".to_string(),
            status: 400,
            validation_errors: errors,
            request_id: request_id.to_string(),
        };

        let body = serde_json::to_vec(&error_response)
            .unwrap_or_else(|_| br#"{"error":"Validation failed","status":400}"#.to_vec());

        Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .header("Content-Type", "application/json")
            .header("X-Request-Id", request_id)
            .body(Full::new(Bytes::from(body)))
            .unwrap_or_else(|_| {
                Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_schema_validation() {
        let schema = json!({
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "minLength": 1
                },
                "age": {
                    "type": "integer",
                    "minimum": 0
                }
            },
            "required": ["name"]
        });

        let config = ApiSchemaConfig {
            schema_file: None,
            schema_content: None,
            request_schema: Some(schema),
            response_schema: None,
            validate_requests: true,
            validate_responses: false,
            strict_mode: false,
        };

        let validator = SchemaValidator::new(config).unwrap();

        // Valid JSON
        let valid_json = json!({
            "name": "John",
            "age": 30
        });

        let schema = validator.request_schema.as_ref().unwrap();
        let result = validator.validate_against_schema(schema, &valid_json, "test-123");
        assert!(result.is_ok());

        // Invalid JSON (missing required field)
        let invalid_json = json!({
            "age": 30
        });

        let result = validator.validate_against_schema(schema, &invalid_json, "test-124");
        assert!(result.is_err());

        // Invalid JSON (wrong type)
        let invalid_json = json!({
            "name": 123,
            "age": "thirty"
        });

        let result = validator.validate_against_schema(schema, &invalid_json, "test-125");
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_request_validation() {
        let schema = json!({
            "type": "object",
            "properties": {
                "email": {
                    "type": "string",
                    "format": "email"
                },
                "password": {
                    "type": "string",
                    "minLength": 8
                }
            },
            "required": ["email", "password"]
        });

        let config = ApiSchemaConfig {
            schema_file: None,
            schema_content: None,
            request_schema: Some(schema),
            response_schema: None,
            validate_requests: true,
            validate_responses: false,
            strict_mode: false,
        };

        let validator = SchemaValidator::new(config).unwrap();

        let request = Request::post("/login")
            .header("Content-Type", "application/json")
            .body(())
            .unwrap();

        // Valid request body
        let valid_body = json!({
            "email": "user@example.com",
            "password": "securepassword123"
        });
        let body_bytes = serde_json::to_vec(&valid_body).unwrap();

        let result = validator
            .validate_request(&request, &body_bytes, "/login", "req-001")
            .await;
        assert!(result.is_ok());

        // Invalid request body
        let invalid_body = json!({
            "email": "not-an-email",
            "password": "short"
        });
        let body_bytes = serde_json::to_vec(&invalid_body).unwrap();

        let result = validator
            .validate_request(&request, &body_bytes, "/login", "req-002")
            .await;
        assert!(result.is_err());
    }
}
