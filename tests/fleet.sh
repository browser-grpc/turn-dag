#!/bin/sh
# Exercise the deployment scripts without connecting to any hosts.
set -eu
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp deploy/control.sh deploy/rollout.sh "$work/"
cd "$work"
export PATH="$work:$PATH"
printf '# nodes\nalpha host-a -\n\nbeta host-b -\n' > fleet.inventory
cp fleet.inventory original
cat > ssh <<'SH'
#!/bin/sh
# Like ssh, consume the rest of the inventory unless stdin is disabled.
if [ "$1" = -n ]; then shift; else cat >/dev/null; fi
shift 4
echo "$1" >> visits
[ "$1" != "${FAIL_HOST:-}" ] || exit 1
case "$2" in
  "cat "*) printf '{"checkpointSigner":"%040d"}\n' 1 ;;
  *) printf '%040d\n' 1 ;;
esac
SH
chmod +x ssh
printf 'host-a\nhost-b\n' > expected
./control.sh rollout image >/dev/null
cmp expected visits
: > visits
./control.sh pins >/dev/null
cmp expected visits
if FAIL_HOST=host-b ./control.sh pins --write >/dev/null; then exit 1; fi
cmp original fleet.inventory
./control.sh pins --write >/dev/null
cmp original fleet.inventory.bak
sed "s/ -$/ $(printf '%040d' 1)/" original > updated
cmp updated fleet.inventory

# An unexpected live identity must block a staged rollout and be excluded
# from selection even when its descriptor and beacon agree with each other.
sed -i 's/alpha host-a .*$/alpha host-a changed/' fleet.inventory
if ./control.sh status >/dev/null 2>&1; then exit 1; fi
: > visits
if ./control.sh rollout image >/dev/null 2>&1; then exit 1; fi
test "$(cat visits)" = host-a
./control.sh index index.json
python3 -c 'import json; a,b=json.load(open("index.json"))["nodes"]; assert a["quarantined"] and not b.get("quarantined")'

# Previous files must never override a failed Compose readiness check.
mkdir -p state/descriptor state/checkpoints
echo old > state/descriptor/descriptor.json
echo old > state/checkpoints/checkpoint.cbor
echo TURNDAG_IMAGE=old > .env
cat > docker <<'SH'
#!/bin/sh
case "$*" in
  "compose ps "*) echo previous ;;
  "inspect "*|"image inspect "*) echo sha256:old ;;
  "compose up "*' --wait '*) touch waited; grep -q "^TURNDAG_IMAGE=old$" .env || exit 1; touch recovered ;;
esac
SH
chmod +x docker
if ./rollout.sh image > rollout.log 2>&1; then exit 1; fi
test -f waited
test -f recovered
cmp .env.bak .env
echo 'last-good' > index.json.cbor
touch key
if INDEX_SIGN_IMAGE=broken INDEX_SIGN_SEED_FILE="$PWD/key" ./control.sh index index.json >/dev/null 2>&1; then exit 1; fi
test "$(cat index.json.cbor)" = last-good
echo 'fleet regression tests passed'
