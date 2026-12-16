FEATURE_ARGS=()
if [[ "${OTLP_EXPORT:-0}" == "1" || "${OTLP_EXPORT:-}" == "true" ]]; then
  FEATURE_ARGS=(--features otlp-export)
fi
if [[ "${PRODUCT_ANALYTICS_EXPORT:-0}" == "1" || "${PRODUCT_ANALYTICS_EXPORT:-}" == "true" ]]; then
  FEATURE_ARGS+=(--features product-analytics-export)
fi
if [[ "${APP_PERFORMANCE_TELEMETRY:-0}" == "1" || "${APP_PERFORMANCE_TELEMETRY:-}" == "true" ]]; then
  FEATURE_ARGS+=(--features app-performance-telemetry)
fi
# Release jobs can package an older source tree. Use its own generator and lockfile.
if [[ -f "$CRATE_DIR/bindgen/Cargo.toml" ]]; then
  BINDGEN_ARGS=(-p marmot-uniffi-bindgen)
else
  BINDGEN_ARGS=(-p "$CRATE_NAME" --features cli ${FEATURE_ARGS[@]+"${FEATURE_ARGS[@]}"})
fi
