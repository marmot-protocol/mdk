//! Streaming byte-level JSON structural bounds checked before deserialization.
//!
//! Avoids building an unbounded `serde_json::Value` DOM or recursing deeply on
//! untrusted bytes before parser/deserializer entrypoints run.

use crate::{MAX_COLLECTION_ELEMENTS, MAX_INPUT_BYTES, MAX_NESTING_DEPTH};

/// Structural bound violation detected on raw JSON bytes before decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JsonBoundError {
    InputTooLarge,
    NestingDepthExceeded,
    CollectionElementsExceeded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ContainerKind {
    Array,
    Object,
}

#[derive(Clone, Copy, Debug)]
struct ContainerFrame {
    kind: ContainerKind,
    elements: usize,
    expecting_item: bool,
}

/// Validate that raw JSON bytes stay within `max_bytes`, container nesting
/// depth `<= max_depth`, and per-container element/member count `<= max_elements`
/// in a single O(N) pass without DOM allocation.
pub fn validate_json_bounds(
    bytes: &[u8],
    max_bytes: usize,
    max_depth: usize,
    max_elements: usize,
) -> Result<(), JsonBoundError> {
    if bytes.len() > max_bytes {
        return Err(JsonBoundError::InputTooLarge);
    }

    let mut stack: Vec<ContainerFrame> = Vec::with_capacity(max_depth);
    let mut in_string = false;
    let mut escaped = false;

    for &byte in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }

        match byte {
            b' ' | b'\t' | b'\n' | b'\r' => {}
            b'[' | b'{' => {
                if let Some(parent) = stack.last_mut()
                    && parent.expecting_item
                {
                    parent.elements += 1;
                    parent.expecting_item = false;
                    if parent.elements > max_elements {
                        return Err(JsonBoundError::CollectionElementsExceeded);
                    }
                }
                if stack.len() >= max_depth {
                    return Err(JsonBoundError::NestingDepthExceeded);
                }
                let kind = if byte == b'[' {
                    ContainerKind::Array
                } else {
                    ContainerKind::Object
                };
                stack.push(ContainerFrame {
                    kind,
                    elements: 0,
                    expecting_item: true,
                });
            }
            b']' | b'}' => {
                let close_kind = if byte == b']' {
                    ContainerKind::Array
                } else {
                    ContainerKind::Object
                };
                if stack.last().is_some_and(|frame| frame.kind == close_kind) {
                    stack.pop();
                }
            }
            b',' => {
                if let Some(frame) = stack.last_mut() {
                    if frame.expecting_item {
                        frame.elements += 1;
                        if frame.elements > max_elements {
                            return Err(JsonBoundError::CollectionElementsExceeded);
                        }
                    }
                    frame.expecting_item = true;
                }
            }
            b':' => {}
            b'"' => {
                if let Some(frame) = stack.last_mut()
                    && frame.expecting_item
                {
                    frame.elements += 1;
                    frame.expecting_item = false;
                    if frame.elements > max_elements {
                        return Err(JsonBoundError::CollectionElementsExceeded);
                    }
                }
                in_string = true;
            }
            _ => {
                if let Some(frame) = stack.last_mut()
                    && frame.expecting_item
                {
                    frame.elements += 1;
                    frame.expecting_item = false;
                    if frame.elements > max_elements {
                        return Err(JsonBoundError::CollectionElementsExceeded);
                    }
                }
            }
        }
    }

    Ok(())
}

/// Enforce the workspace fuzz structural caps ([`MAX_INPUT_BYTES`],
/// [`MAX_NESTING_DEPTH`], [`MAX_COLLECTION_ELEMENTS`]).
pub fn validate_default_json_bounds(bytes: &[u8]) -> Result<(), JsonBoundError> {
    validate_json_bounds(
        bytes,
        MAX_INPUT_BYTES,
        MAX_NESTING_DEPTH,
        MAX_COLLECTION_ELEMENTS,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_input_byte_cap() {
        let oversized = vec![b' '; MAX_INPUT_BYTES + 1];
        assert_eq!(
            validate_default_json_bounds(&oversized),
            Err(JsonBoundError::InputTooLarge)
        );
    }

    #[test]
    fn enforces_nesting_depth_exact_boundary() {
        let depth_16 = format!("{}0{}", "[".repeat(16), "]".repeat(16));
        assert_eq!(validate_default_json_bounds(depth_16.as_bytes()), Ok(()));

        let depth_17 = format!("{}0{}", "[".repeat(17), "]".repeat(17));
        assert_eq!(
            validate_default_json_bounds(depth_17.as_bytes()),
            Err(JsonBoundError::NestingDepthExceeded)
        );

        let obj_depth_16 = format!("{}0{}", "{\"k\":".repeat(16), "}".repeat(16));
        assert_eq!(
            validate_default_json_bounds(obj_depth_16.as_bytes()),
            Ok(())
        );

        let obj_depth_17 = format!("{}0{}", "{\"k\":".repeat(17), "}".repeat(17));
        assert_eq!(
            validate_default_json_bounds(obj_depth_17.as_bytes()),
            Err(JsonBoundError::NestingDepthExceeded)
        );
    }

    #[test]
    fn enforces_collection_elements_exact_boundary_including_inner_arrays_and_objects() {
        let ok_elems: Vec<String> = (0..MAX_COLLECTION_ELEMENTS)
            .map(|i| format!("\"v{i}\""))
            .collect();
        let inner_64 = format!("{{\"tags\":[{}]}}", ok_elems.join(","));
        assert_eq!(validate_default_json_bounds(inner_64.as_bytes()), Ok(()));

        let bad_elems: Vec<String> = (0..(MAX_COLLECTION_ELEMENTS + 3))
            .map(|i| format!("\"v{i}\""))
            .collect();
        let inner_67 = format!("{{\"tags\":[{}]}}", bad_elems.join(","));
        assert_eq!(
            validate_default_json_bounds(inner_67.as_bytes()),
            Err(JsonBoundError::CollectionElementsExceeded)
        );

        let obj_65_pairs: Vec<String> = (0..(MAX_COLLECTION_ELEMENTS + 1))
            .map(|i| format!("\"k{i}\":{i}"))
            .collect();
        let obj_65 = format!("{{{}}}", obj_65_pairs.join(","));
        assert_eq!(
            validate_default_json_bounds(obj_65.as_bytes()),
            Err(JsonBoundError::CollectionElementsExceeded)
        );
    }

    #[test]
    fn ignores_delimiters_inside_json_strings_and_escapes() {
        let deep_string = format!(
            "[\"{}{}{}\",\"[1,2,3]\"]",
            "{".repeat(32),
            "\\\"",
            ",".repeat(128)
        );
        assert_eq!(validate_default_json_bounds(deep_string.as_bytes()), Ok(()));
    }

    #[test]
    fn rejects_comma_flood_without_values() {
        let commas = format!("[{}]", ",".repeat(MAX_COLLECTION_ELEMENTS + 1));
        assert_eq!(
            validate_default_json_bounds(commas.as_bytes()),
            Err(JsonBoundError::CollectionElementsExceeded)
        );
    }
}
