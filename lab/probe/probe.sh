#!/bin/sh
# Research probe: which libvips loader claims each candidate payload, whether it
# is tagged untrusted, and whether the referenced host file is actually read.
# Run inside the lab image with this directory and /payloads mounted.
set -u
export BUNDLE_GEMFILE="${BUNDLE_GEMFILE:-/srv/app/Gemfile}"
cd /tmp || exit 1

version=$(bundle exec ruby -rvips -e \
  'puts "#{Vips.version(0)}.#{Vips.version(1)}.#{Vips.version(2)}"')
echo "== libvips $version =="
echo

found=false
for f in /payloads/*; do
  [ -f "$f" ] || continue
  found=true
  b=$(basename "$f")
  cp "$f" "/tmp/$b"
  printf '%-24s ' "$b"

  loader=$(bundle exec ruby -rvips -e \
    'puts(Vips.vips_foreign_find_load(ARGV.fetch(0)) || "(none)")' \
    -- "/tmp/$b" 2>/dev/null)
  [ -z "$loader" ] && loader="(none)"
  printf 'loader=%-24s ' "$loader"

  hdr=$(bundle exec ruby -rvips -e \
    'i = Vips::Image.new_from_file(ARGV.fetch(0), access: :sequential);
     puts "#{i.width}x#{i.height} #{i.format} #{i.interpretation}"' \
    -- "/tmp/$b" 2>&1 | head -1)
  printf 'hdr=%s\n' "$hdr"

  # Does it survive an actual pixel-producing pipeline (what a variant does)?
  rm -f "/tmp/out_$b.png" "/tmp/blk_$b.png"
  err=$(bundle exec ruby -rvips -e \
    'Vips::Image.new_from_file(ARGV.fetch(0), access: :sequential)
      .write_to_file(ARGV.fetch(1))' \
    -- "/tmp/$b" "/tmp/out_$b.png" 2>&1)
  if [ -f "/tmp/out_$b.png" ]; then
    echo "    render: OK -> $(stat -c %s "/tmp/out_$b.png") bytes png"
  else
    echo "    render: FAIL: $(echo "$err" | head -2 | tr '\n' ' ')"
  fi

  # Same call with untrusted operations blocked (the Rails 8.1.3.1 fix).
  blocked_loader=$(bundle exec ruby -rvips -e \
    'Vips.block_untrusted(true);
     puts(Vips.vips_foreign_find_load(ARGV.fetch(0)) || "(none)")' \
    -- "/tmp/$b" 2>/dev/null)
  errb=$(bundle exec ruby -rvips -e \
    'Vips.block_untrusted(true);
     Vips::Image.new_from_file(ARGV.fetch(0), access: :sequential)
       .write_to_file(ARGV.fetch(1))' \
    -- "/tmp/$b" "/tmp/blk_$b.png" 2>&1)
  if [ "$loader" != "(none)" ] && [ "$blocked_loader" = "(none)" ]; then
    echo "    blocked-by-Vips.block_untrusted: YES"
  elif [ -f "/tmp/blk_$b.png" ]; then
    echo "    blocked-by-Vips.block_untrusted: no (still renders)"
  else
    echo "    blocked-by-Vips.block_untrusted: n/a ($(echo "$errb" | head -1))"
  fi
  echo
done

if [ "$found" != true ]; then
  echo "no payload files found under /payloads" >&2
  exit 1
fi
