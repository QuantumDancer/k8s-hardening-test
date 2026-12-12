#!/usr/bin/env bats
# The values of `flux-runtime-info` travel through the flux-operator-bootstrap module's Job
# (v0.10.0: charts/flux-operator-bootstrap/templates/configmap.yaml and scripts/bootstrap.sh)
# before any layer substitutes them, and three live starts of increment 4 failed there: `\.` is an
# invalid escape in the ConfigMap's double-quoted YAML scalar, and a JSON or flow-sequence value
# broke the scalar or the export. `check:platform` substitutes the same keys with `sed`, which
# accepts anything, so its placeholders could drift from what survives the Job (its verify subject
# still held `\.` after the module moved to `[.]`).
#
# So the placeholders are held to two things here: they name exactly the keys the module writes,
# and each survives the Job's four steps unchanged. A placeholder is chosen to have the shape of
# the real value, so a shape the Job cannot carry fails here rather than in a session.
#
# Controls: OWASP-K8S-2025 K04

bats_require_minimum_version 1.5.0

setup() {
  cd "$BATS_TEST_DIRNAME/.." || exit
  MODULE=infra/modules/flux/main.tf
  CHECK=mise-tasks/check/platform
  # The `declare -A placeholders=( ... )` block of check:platform, without its comments, made
  # global (`-gA`): a plain `declare` in this function would be local to it.
  eval "$(awk '/^declare -A placeholders=\(/ { on = 1 } on && !/^ *#/ { print } on && /^\)/ { exit }' "$CHECK" |
    sed 's/^declare -A /declare -gA /')"
  # The eval above assigns it, which shellcheck cannot see.
  # shellcheck disable=SC2154
  ((${#placeholders[@]} > 0))
}

# The keys of `managed_resources.runtime_info.data` in the module, one per line, sorted.
module_keys() {
  awk '/^    runtime_info = \{/ { on = 1 } on && /^      data = \{/ { in_data = 1; next }
    in_data && /^      \}/ { exit } in_data && /^ +[a-z_]+ += / { print $1 }' "$MODULE" | sort
}

@test "check:platform has a placeholder for exactly the keys the module writes into flux-runtime-info" {
  local placeholder_keys
  placeholder_keys=$(printf '%s\n' "${!placeholders[@]}" | sort)
  [[ -n "$(module_keys)" ]]
  diff <(module_keys) <(echo "$placeholder_keys")
}

@test "every placeholder survives the bootstrap Job's ConfigMap and export unchanged" {
  local env_file="$BATS_TEST_TMPDIR/runtime-info.env" manifest="$BATS_TEST_TMPDIR/configmap.yaml"
  local key value export_args=''

  # Step 1, the chart: one `{{ $key }}={{ $value }}` line per key in a block scalar, so a value
  # with a newline would split.
  for key in "${!placeholders[@]}"; do
    [[ "${placeholders[$key]}" != *$'\n'* ]]
    printf '%s=%s\n' "$key" "${placeholders[$key]}"
  done >"$env_file"

  # Steps 2 and 3, the script: `read` splits each line at the first `=`, and each value goes into
  # a double-quoted YAML scalar, where a `"` ends it early and a backslash starts an escape.
  printf 'data:\n' >"$manifest"
  while IFS="=" read -r key value; do
    printf '  %s: "%s"\n' "$key" "$value" >>"$manifest"
    export_args="${export_args} ${key}=${value}"
  done <"$env_file"
  for key in "${!placeholders[@]}"; do
    run -0 yq -r ".data.$key" "$manifest"
    [[ "$output" == "${placeholders[$key]}" ]] || {
      echo "$key: the ConfigMap holds '$output', not '${placeholders[$key]}'"
      return 1
    }
  done

  # Step 4, the script: every pair goes unquoted into one `sh -c "export ..."`, so a space splits a
  # value and a `$name` expands. The Job's shell is busybox sh; `sh` here is the closest stand-in.
  for key in "${!placeholders[@]}"; do
    # The single quotes are for the inner shell, which expands the variable.
    # shellcheck disable=SC2016
    run -0 sh -c "export${export_args}; printf '%s' \"\$$key\""
    [[ "$output" == "${placeholders[$key]}" ]] || {
      echo "$key: the export yields '$output', not '${placeholders[$key]}'"
      return 1
    }
  done
}

@test "the module escapes the verify subject's dots as [.], which the Job's YAML scalar carries" {
  run -0 grep '^  flux_verify_subject = ' "$MODULE"
  [[ "$output" != *\\* ]]
  [[ "${placeholders[flux_verify_subject]}" == *'[.]'* ]]
}
