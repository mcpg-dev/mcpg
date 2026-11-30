//! Checks of the pipeline steps that ask the client for input: the
//! elicitation `requestedSchema`, the per-mode required fields, and the
//! sampling tool list.
//!
//! An elicitation form schema is the restricted JSON Schema of MCP
//! 2026-07-28 (`ElicitRequestFormParams.requestedSchema`): a flat object
//! whose every property is a `PrimitiveSchemaDefinition` — string, number /
//! integer, boolean, or a single- / multi-select enum (SEP-1330), each with
//! an optional `default` of its own type (SEP-1034).

use serde_json::{Map, Value};

use super::{GatherInputConfig, PipelineElicitationMode, PipelineStepConfig};

/// `StringSchema.format` values.
const STRING_FORMATS: &[&str] = &["email", "uri", "date", "date-time"];

/// Whether `schema` is a valid elicitation `requestedSchema`. `None` (no
/// schema) is valid here; a form-mode step checks presence itself.
pub(crate) fn validate_requested_schema(schema: Option<&Value>) -> Result<(), String> {
    let Some(schema) = schema else {
        return Ok(());
    };
    let Some(obj) = schema.as_object() else {
        return Err("requestedSchema must be a JSON object".to_owned());
    };
    match obj.get("type") {
        Some(t) if t == "object" => {}
        Some(t) => return Err(format!("requestedSchema type must be \"object\", got {t}")),
        None => return Err("requestedSchema needs `type: \"object\"`".to_owned()),
    }
    let Some(props) = obj.get("properties").and_then(Value::as_object) else {
        return Err("requestedSchema needs a `properties` object".to_owned());
    };
    for (name, prop) in props {
        validate_property(prop).map_err(|e| format!("requestedSchema.properties.{name}: {e}"))?;
    }
    if let Some(required) = obj.get("required") {
        let Some(list) = required.as_array() else {
            return Err("requestedSchema.required must be an array of property names".to_owned());
        };
        for entry in list {
            match entry.as_str() {
                Some(name) if props.contains_key(name) => {}
                Some(name) => {
                    return Err(format!(
                        "requestedSchema.required names '{name}', which is not a property"
                    ));
                }
                None => {
                    return Err(
                        "requestedSchema.required must be an array of property names".to_owned(),
                    );
                }
            }
        }
    }
    Ok(())
}

/// One property: a `PrimitiveSchemaDefinition`.
fn validate_property(prop: &Value) -> Result<(), String> {
    let Some(p) = prop.as_object() else {
        return Err("must be an object schema".to_owned());
    };
    let ty = match p.get("type") {
        Some(Value::String(s)) => s.as_str(),
        Some(other) => {
            return Err(format!(
                "`type` must be one string (string, number, integer, boolean or array), got {other}"
            ));
        }
        None => {
            return Err(
                "needs a `type` of string, number, integer, boolean or array (a multi-select enum)"
                    .to_owned(),
            );
        }
    };
    check_optional_string(p, "title")?;
    check_optional_string(p, "description")?;
    let default = p.get("default");
    match ty {
        "string" => validate_string_property(p, default),
        "number" | "integer" => {
            for key in ["minimum", "maximum"] {
                if p.get(key).is_some_and(|v| !v.is_number()) {
                    return Err(format!("`{key}` must be a number"));
                }
            }
            if let Some(d) = default {
                let fits = if ty == "integer" {
                    d.is_i64() || d.is_u64() || d.as_f64().is_some_and(|f| f.fract() == 0.0)
                } else {
                    d.is_number()
                };
                if !fits {
                    return Err(format!("`default` {d} is not of type {ty}"));
                }
            }
            reject_keys(p, &["enum", "oneOf", "anyOf", "items"])
        }
        "boolean" => {
            if default.is_some_and(|d| !d.is_boolean()) {
                return Err("`default` must be a boolean".to_owned());
            }
            reject_keys(p, &["enum", "oneOf", "anyOf", "items"])
        }
        "array" => validate_multi_select(p, default),
        other => Err(format!(
            "type {other:?} is not allowed (string, number, integer, boolean, or array for a \
             multi-select enum)"
        )),
    }
}

/// `StringSchema`, `UntitledSingleSelectEnumSchema`,
/// `TitledSingleSelectEnumSchema` or `LegacyTitledEnumSchema`.
fn validate_string_property(p: &Map<String, Value>, default: Option<&Value>) -> Result<(), String> {
    reject_keys(p, &["anyOf", "items"])?;
    let options = match (p.get("enum"), p.get("oneOf")) {
        (Some(_), Some(_)) => return Err("use `enum` or `oneOf`, not both".to_owned()),
        (Some(list), None) => {
            let values = string_list(list).ok_or("`enum` must be a non-empty array of strings")?;
            if let Some(names) = p.get("enumNames") {
                let names =
                    string_list(names).ok_or("`enumNames` must be a non-empty array of strings")?;
                if names.len() != values.len() {
                    return Err("`enumNames` must have one name per `enum` value".to_owned());
                }
            }
            Some(values)
        }
        (None, Some(list)) => Some(titled_options(list, "oneOf")?),
        (None, None) => None,
    };
    if let Some(format) = p.get("format") {
        match format.as_str() {
            Some(f) if STRING_FORMATS.contains(&f) => {}
            _ => {
                return Err(format!(
                    "`format` must be one of {STRING_FORMATS:?}, got {format}"
                ));
            }
        }
    }
    for key in ["minLength", "maxLength"] {
        if p.get(key).is_some_and(|v| v.as_u64().is_none()) {
            return Err(format!("`{key}` must be a non-negative integer"));
        }
    }
    if let Some(d) = default {
        let Some(d) = d.as_str() else {
            return Err("`default` must be a string".to_owned());
        };
        if let Some(options) = &options
            && !options.iter().any(|o| o == d)
        {
            return Err(format!("`default` {d:?} is not one of the options"));
        }
    }
    Ok(())
}

/// `UntitledMultiSelectEnumSchema` or `TitledMultiSelectEnumSchema`.
fn validate_multi_select(p: &Map<String, Value>, default: Option<&Value>) -> Result<(), String> {
    reject_keys(p, &["enum", "oneOf", "anyOf"])?;
    let Some(items) = p.get("items").and_then(Value::as_object) else {
        return Err("a multi-select enum needs an `items` object".to_owned());
    };
    let options = match (items.get("enum"), items.get("anyOf")) {
        (Some(list), None) => {
            if items.get("type").and_then(Value::as_str) != Some("string") {
                return Err(
                    "`items` of an untitled multi-select needs `type: \"string\"`".to_owned(),
                );
            }
            string_list(list).ok_or("`items.enum` must be a non-empty array of strings")?
        }
        (None, Some(list)) => titled_options(list, "items.anyOf")?,
        _ => {
            return Err(
                "`items` needs `type: \"string\"` with `enum`, or `anyOf` of `{const, title}`"
                    .to_owned(),
            );
        }
    };
    for key in ["minItems", "maxItems"] {
        if p.get(key).is_some_and(|v| v.as_u64().is_none()) {
            return Err(format!("`{key}` must be a non-negative integer"));
        }
    }
    if let Some(d) = default {
        let Some(values) = d.as_array() else {
            return Err("`default` of a multi-select must be an array of strings".to_owned());
        };
        for v in values {
            match v.as_str() {
                Some(s) if options.iter().any(|o| o == s) => {}
                _ => return Err(format!("`default` entry {v} is not one of the options")),
            }
        }
    }
    Ok(())
}

/// The `const` values of a `[{const, title}]` list.
fn titled_options(list: &Value, key: &str) -> Result<Vec<String>, String> {
    let entries = list
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| format!("`{key}` must be a non-empty array of {{const, title}}"))?;
    entries
        .iter()
        .map(|entry| {
            let constant = entry.get("const").and_then(Value::as_str);
            let title = entry.get("title").and_then(Value::as_str);
            match (constant, title) {
                (Some(c), Some(_)) => Ok(c.to_owned()),
                _ => Err(format!(
                    "every `{key}` entry needs a string `const` and a string `title`"
                )),
            }
        })
        .collect()
}

fn string_list(list: &Value) -> Option<Vec<String>> {
    let entries = list.as_array().filter(|a| !a.is_empty())?;
    entries
        .iter()
        .map(|v| v.as_str().map(str::to_owned))
        .collect()
}

fn check_optional_string(p: &Map<String, Value>, key: &str) -> Result<(), String> {
    if p.get(key).is_some_and(|v| !v.is_string()) {
        return Err(format!("`{key}` must be a string"));
    }
    Ok(())
}

fn reject_keys(p: &Map<String, Value>, keys: &[&str]) -> Result<(), String> {
    match keys.iter().find(|k| p.contains_key(**k)) {
        Some(key) => Err(format!("`{key}` is not allowed on this property type")),
        None => Ok(()),
    }
}

/// Whether an accepted form-mode answer's `content` fits the step's
/// `requestedSchema`: every required field present, every value a
/// string, number, boolean or string array that matches its property.
pub(crate) fn validate_elicitation_content(schema: &Value, content: &Value) -> Result<(), String> {
    let Some(content) = content.as_object() else {
        return Err("the accepted elicitation content must be an object".to_owned());
    };
    let validator = super::schema_safety::compile_checked(schema, "requestedSchema")
        .map_err(|e| format!("{e:#}"))?;
    let errors: Vec<String> = validator
        .iter_errors(&Value::Object(content.clone()))
        .map(|e| {
            if e.instance_path.as_str().is_empty() {
                e.to_string()
            } else {
                format!("{}: {e}", e.instance_path)
            }
        })
        .collect();
    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    for (key, value) in content {
        let primitive = match value {
            Value::String(_) | Value::Number(_) | Value::Bool(_) => true,
            Value::Array(items) => items.iter().all(Value::is_string),
            _ => false,
        };
        if !primitive {
            return Err(format!(
                "{key}: an elicitation answer value is a string, number, boolean or string array"
            ));
        }
    }
    Ok(())
}

/// Whether `url` is an absolute `http(s)` URL with a host.
fn is_http_url(url: &str) -> bool {
    url::Url::parse(url.trim())
        .is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
}

/// Config-load checks of a pipeline's input-gathering steps: a form-mode
/// elicitation has a valid `requested_schema`, a URL-mode one an http(s)
/// `url`, a gather elicitation input a valid `requested_schema`, and every
/// sampling tool is an MCP `Tool`.
pub(crate) fn validate_pipeline_steps(
    steps: &[PipelineStepConfig],
    path: &str,
) -> anyhow::Result<()> {
    for (i, step) in steps.iter().enumerate() {
        let step_path = format!("{path}.steps[{i}] (id `{}`)", step.id());
        match step {
            PipelineStepConfig::Elicitation(e) => match e.mode {
                PipelineElicitationMode::Form => {
                    if e.requested_schema.is_none() {
                        anyhow::bail!(
                            "{step_path}: a form-mode elicitation needs `requested_schema`"
                        );
                    }
                    validate_requested_schema(e.requested_schema.as_ref())
                        .map_err(|r| anyhow::anyhow!("{step_path}: {r}"))?;
                }
                PipelineElicitationMode::Url => match e.url.as_deref() {
                    // A templated URL is rendered per call; only its
                    // scheme prefix is known at load time.
                    Some(url) if is_http_url(url) || is_templated_http_url(url) => {}
                    Some(url) => anyhow::bail!(
                        "{step_path}: a URL-mode elicitation `url` must be an absolute http(s) \
                         URL, got {url:?}"
                    ),
                    None => anyhow::bail!("{step_path}: a URL-mode elicitation needs `url`"),
                },
            },
            PipelineStepConfig::Sampling(s) => {
                for (t, tool) in s.tools.iter().flatten().enumerate() {
                    if let Some(problem) = crate::protocol::sampling_tool_problem(tool) {
                        anyhow::bail!("{step_path}.tools[{t}]: {problem}");
                    }
                }
            }
            PipelineStepConfig::Gather(g) => {
                for (n, input) in g.inputs.iter().enumerate() {
                    if let GatherInputConfig::Elicitation {
                        requested_schema, ..
                    } = input
                    {
                        let Some(schema) = requested_schema else {
                            anyhow::bail!(
                                "{step_path}.inputs[{n}]: a gather elicitation is a form and \
                                 needs `requested_schema`"
                            );
                        };
                        validate_requested_schema(Some(schema))
                            .map_err(|r| anyhow::anyhow!("{step_path}.inputs[{n}]: {r}"))?;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// A URL whose scheme and authority are literal but whose rest holds a
/// `${…}` placeholder.
fn is_templated_http_url(url: &str) -> bool {
    let url = url.trim();
    let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    else {
        return false;
    };
    url.contains("${") && !rest.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn props(p: Value) -> Value {
        json!({ "type": "object", "properties": p })
    }

    #[test]
    fn every_primitive_schema_definition_is_accepted() {
        let schema = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {
                "name": { "type": "string", "title": "Name", "minLength": 1, "default": "Ann" },
                "email": { "type": "string", "format": "email" },
                "age": { "type": "integer", "minimum": 0, "default": 30 },
                "score": { "type": "number", "default": 9.5 },
                "ok": { "type": "boolean", "default": true },
                "one": { "type": "string", "enum": ["a", "b"], "default": "a" },
                "legacy": { "type": "string", "enum": ["a", "b"], "enumNames": ["A", "B"] },
                "titled": {
                    "type": "string",
                    "oneOf": [{ "const": "x", "title": "X" }, { "const": "y", "title": "Y" }],
                    "default": "y"
                },
                "many": {
                    "type": "array",
                    "minItems": 1,
                    "items": { "type": "string", "enum": ["a", "b", "c"] },
                    "default": ["a", "c"]
                },
                "many_titled": {
                    "type": "array",
                    "items": { "anyOf": [{ "const": "x", "title": "X" }] },
                    "default": ["x"]
                }
            },
            "required": ["name"]
        });
        validate_requested_schema(Some(&schema)).unwrap();
        validate_requested_schema(None).unwrap();
    }

    #[test]
    fn a_default_outside_the_enum_is_refused() {
        for p in [
            json!({ "c": { "type": "string", "enum": ["a", "b"], "default": "z" } }),
            json!({ "c": { "type": "string", "oneOf": [{ "const": "a", "title": "A" }], "default": "b" } }),
            json!({ "c": { "type": "array", "items": { "type": "string", "enum": ["a"] }, "default": ["a", "b"] } }),
            json!({ "c": { "type": "array", "items": { "type": "string", "enum": ["a"] }, "default": "a" } }),
        ] {
            let err = validate_requested_schema(Some(&props(p.clone()))).unwrap_err();
            assert!(err.contains("default"), "{p}: {err}");
        }
    }

    #[test]
    fn a_default_of_the_wrong_type_is_refused() {
        for p in [
            json!({ "c": { "type": "string", "default": 1 } }),
            json!({ "c": { "type": "integer", "default": 1.5 } }),
            json!({ "c": { "type": "number", "default": "1" } }),
            json!({ "c": { "type": "boolean", "default": "true" } }),
        ] {
            assert!(
                validate_requested_schema(Some(&props(p.clone()))).is_err(),
                "{p}"
            );
        }
    }

    #[test]
    fn type_unions_and_composite_shapes_are_refused() {
        for p in [
            json!({ "c": { "type": ["string", "null"] } }),
            json!({ "c": { "type": "null" } }),
            json!({ "c": { "type": "object", "properties": {} } }),
            json!({ "c": { "anyOf": [{ "type": "object" }, { "type": "object" }] } }),
            json!({ "c": { "type": "string", "anyOf": [{ "type": "object" }] } }),
            json!({ "c": { "enum": ["a", "b"] } }),
            json!({ "c": { "type": "array" } }),
            json!({ "c": { "type": "array", "items": { "type": "integer", "enum": [1] } } }),
            json!({ "c": { "type": "string", "format": "uuid" } }),
            json!({ "c": { "type": "string", "oneOf": [{ "const": "a" }] } }),
        ] {
            assert!(
                validate_requested_schema(Some(&props(p.clone()))).is_err(),
                "{p}"
            );
        }
    }

    #[test]
    fn the_root_must_be_an_object_with_properties() {
        for s in [
            json!({ "type": "array" }),
            json!({ "properties": {} }),
            json!({ "type": "object" }),
            json!({ "type": "object", "properties": {}, "required": ["missing"] }),
            json!("form"),
        ] {
            assert!(validate_requested_schema(Some(&s)).is_err(), "{s}");
        }
    }

    #[test]
    fn content_is_checked_against_the_requested_schema() {
        let schema = json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "tags": { "type": "array", "items": { "type": "string", "enum": ["a", "b"] } }
            },
            "required": ["name"]
        });
        validate_elicitation_content(&schema, &json!({ "name": "x", "tags": ["a"] })).unwrap();
        assert!(validate_elicitation_content(&schema, &json!({ "tags": ["a"] })).is_err());
        assert!(validate_elicitation_content(&schema, &json!({ "name": 1 })).is_err());
        assert!(
            validate_elicitation_content(&schema, &json!({ "name": "x", "tags": ["z"] })).is_err()
        );
        assert!(validate_elicitation_content(&schema, &json!({ "name": "x", "o": {} })).is_err());
        assert!(validate_elicitation_content(&schema, &json!("x")).is_err());
    }

    #[test]
    fn url_checks_accept_http_and_templated_urls() {
        assert!(is_http_url("https://auth.example.com/flow"));
        assert!(is_http_url("http://localhost:8080/x"));
        assert!(!is_http_url("javascript:alert(1)"));
        assert!(!is_http_url("/relative"));
        assert!(is_templated_http_url("https://${var.HOST}/requests/new"));
        assert!(!is_templated_http_url("${var.URL}"));
        assert!(!is_templated_http_url("https://example.com"));
    }
}
