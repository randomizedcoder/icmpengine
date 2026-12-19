#!/usr/bin/env bash
# perf-guards: what the compiler does with the per-packet code.
#
#   perf-guards.bash OUT_DIR BCE_FILES INLINE_FUNCS
#
# BCE_FILES and INLINE_FUNCS are newline-separated lists. Run from the
# module's directory with an empty build cache: the compiler reports nothing
# for a package it does not recompile.
#
# Fails when
#   - a listed file keeps a bounds check (Found IsInBounds / IsSliceInBounds)
#     on a line not marked `// bce:ok <reason>`, or
#   - a listed function is not reported as "can inline".
# Writes OUT_DIR/bce.txt (every bounds check in the package), escape.txt
# (what moves to the heap) and inline.txt (inlining decisions) for review.
set -euo pipefail

out=$1
mapfile -t bce_files < <(grep -v '^$' <<<"$2" || true)
mapfile -t inline_funcs < <(grep -v '^$' <<<"$3" || true)
mkdir -p "$out"

pkg=$(go list .)
# One compile gives all three reports; -m=2 says why a function is not inlined.
go build -gcflags="$pkg=-m=2 -d=ssa/check_bce/debug=1" . 2>"$out/compiler.txt" || {
  cat "$out/compiler.txt"
  exit 1
}
grep -E ': Found Is(Slice)?InBounds$' "$out/compiler.txt" >"$out/bce.txt" || true
grep -E '(escapes to heap|moved to heap)' "$out/compiler.txt" | grep -v ' flow: ' >"$out/escape.txt" || true
grep -E ': (can inline|cannot inline|inlining call to) ' "$out/compiler.txt" >"$out/inline.txt" || true
if ! [ -s "$out/inline.txt" ]; then
  echo "perf-guards: the compiler reported nothing; was the package cached?" >&2
  exit 1
fi

failed=0
for file in "${bce_files[@]}"; do
  [ -f "$file" ] || { echo "perf-guards: listed file is missing: $file" >&2; exit 1; }
  while IFS=: read -r path line col _; do
    if ! sed -n "${line}p" "$file" | grep -q '// bce:ok [^ ]'; then
      echo "$path:$line:$col: bounds check; restructure it away, or mark the line '// bce:ok <reason>'"
      failed=1
    fi
  done < <(grep -E "^(\./)?${file//./\\.}:" "$out/bce.txt" || true)
done

for fn in "${inline_funcs[@]}"; do
  if ! grep -qF ": can inline $fn" "$out/inline.txt"; then
    echo "$fn: no longer inlinable"
    grep -F ": cannot inline $fn:" "$out/inline.txt" || true
    failed=1
  fi
done

echo "perf-guards: $(wc -l <"$out/bce.txt") bounds checks in the package, $(wc -l <"$out/escape.txt") heap escapes;" \
  "${#bce_files[@]} files and ${#inline_funcs[@]} functions guarded"
exit "$failed"
