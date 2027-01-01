#!/bin/sh
# scripts/test-token-new.sh -- `haskoki-ctl token new`, then the token it made
# in the hands of real clients (pkcs11-tool, ssh-keygen, p11-kit and
# pkcs11-provider, each when the image has it), verified with openssl against
# the original public keys.
#
# Run (from haskoki/), inside the Docker toolchain image:
#   docker run --rm -v "$PWD:/work" -w /work haskoki-dev \
#     scripts/test-token-new.sh
set -u

cd "$(dirname "$0")/.." || exit 1

fail() {
  echo "FAIL: $1"
  exit 1
}

if [ "${HASKOKI_DRIVER_SKIP_BUILD:-0}" = "1" ]; then
  echo "build skipped by coordinator (HASKOKI_DRIVER_SKIP_BUILD=1)"
else
  cabal build all || fail "cabal build all failed"
fi

CTL=$(find dist-newstyle -path '*haskoki-ctl/haskoki-ctl' -type f | sort | head -1)
[ -n "$CTL" ] || fail "haskoki-ctl binary not found (run: cabal build all)"
CTL="$PWD/$CTL"
SRC=$PWD
OSSL=$(command -v openssl || echo /opt/openssl/bin/openssl)
[ -x "$OSSL" ] || fail "no openssl command"
unset HASKOKI_CONFIG HASKOKI_MODULE HASKOKI_TRACE

WORK=$(mktemp -d "${TMPDIR:-/tmp}/token-new.XXXXXX") || exit 1
cd "$WORK" || exit 1
echo "scratch: $WORK"

# A refusal: exit 1, the reason on stderr, and no token directory left behind.
refused() { # reason-substring args...
  WANT=$1; shift
  "$CTL" token new "$@" > refused.out 2> refused.err
  RC=$?
  [ "$RC" -eq 1 ] || { cat refused.err; fail "want exit 1, got $RC for: $*"; }
  grep -qF -- "$WANT" refused.err || { cat refused.err; fail "refusal does not say '$WANT'"; }
  echo "refused: $WANT"
}

# --- the plain token -------------------------------------------------------
# A space in the path: CI workspaces have them.
"$CTL" token new --dir "a token" > new.out || fail "token new refused"
cat new.out
T="$WORK/a token"
for f in haskoki.toml token.sqlite env.sh token.env haskoki.module openssl.cnf; do
  [ -f "$T/$f" ] || fail "missing $f"
done
! grep -F "$WORK" "$T/haskoki.toml" || fail "haskoki.toml does not work in another place"
grep -qF ". '$T/env.sh'" new.out || fail "the line to paste is missing"
(
  . "$T/env.sh"
  [ "$HASKOKI_CONFIG" = "$T/haskoki.toml" ] || exit 1
  [ -f "$HASKOKI_MODULE" ] || exit 1
  [ "$HASKOKI_USER_PIN" = 1234 ] && [ "$HASKOKI_SO_PIN" = 5678 ] || exit 1
) || fail "env.sh does not describe the token"
printf '%s\n' "HASKOKI_CONFIG=$T/haskoki.toml" "HASKOKI_USER_PIN=1234" "HASKOKI_SO_PIN=5678" > want.env
grep -v '^HASKOKI_MODULE=/' "$T/token.env" | cmp - want.env || fail "token.env does not describe the token"
# The token has a control file, so live works as it is.
(
  . "$T/env.sh"
  "$CTL" live set write_protected true && [ -f "$T/live.toml" ] || exit 1
  "$CTL" live show --dir "$T" | grep -q 'write_protected = true' || exit 1
  "$CTL" live clear && [ ! -e "$T/live.toml" ]
) || fail "live does not work after env.sh"

# --- the PIN in openssl.cnf is the PIN (#115) -------------------------------
# NCONF strips unquoted edge spaces and drops backquotes; each generated
# file must round-trip through the system parser byte-exact, and agree
# with env.sh.
cc -std=c11 -O2 -g -Wall -Wextra -Werror -o pin-roundtrip \
  "$SRC/tests/c/openssl_pin_roundtrip.c" -ldl || fail "cc openssl_pin_roundtrip"
roundtrip() { # dir pin
  "$CTL" token new --dir "$1" --user-pin "$2" > pin.out || fail "token new refused: $2"
  [ -f "$1/openssl.cnf" ] || fail "missing openssl.cnf for: $2"
  ./pin-roundtrip "$1/openssl.cnf" "$2" || fail "openssl.cnf loses bytes of: $2"
  ( . "./$1/env.sh" && [ "$HASKOKI_USER_PIN" = "$2" ] ) || fail "env.sh disagrees for: $2"
  echo "round-trip: $2"
}
roundtrip pin-issue ' 11111 '
roundtrip pin-trail '1111 '
roundtrip pin-lead ' 1111'
roundtrip pin-inner '12 34'
roundtrip pin-squote "it's 9 long"
roundtrip pin-dquote "q\"q1"
roundtrip pin-both "a\"b'c"
roundtrip pin-digits 1234
roundtrip pin-tick 'a`b1'
roundtrip pin-special 'a#b$c\d'
# A simple PIN stays unquoted, as before.
grep -qF 'pkcs11-module-token-pin = 1234' pin-digits/openssl.cnf \
  || fail "a simple PIN is quoted now"

# --- a token for each --label -----------------------------------------------
"$CTL" token new --dir named --label alpha --label "beta two" > named.out || fail "two labels refused"
grep -qF 'labels = ["alpha", "beta two"]' named/haskoki.toml || fail "the labels are not in haskoki.toml"
"$CTL" token show --dir named > named.show || fail "token show of two named tokens"
grep -qF 'slot 1: token "beta two"' named.show || fail "the second token has not its name"
refused "two tokens cannot have the name" --dir bad --label alpha --label alpha
refused "--slots goes with one --label" --dir bad --label alpha --label beta --slots 2

# --- refusals --------------------------------------------------------------
refused "not empty" --dir "a token"
"$OSSL" genpkey -algorithm ED25519 -out ok.pem 2>/dev/null || fail "genpkey"
printf 'not a PEM file\n' > junk.pem
"$OSSL" genpkey -algorithm ED25519 -aes-256-cbc -pass pass:secret -out locked.pem 2>/dev/null \
  || fail "genpkey (encrypted)"
refused "junk.pem" --dir r1 --import junk.pem
refused "absent.pem" --dir r2 --import ok.pem absent.pem
refused "encrypted" --dir r3 --import locked.pem
refused "label" --dir r4 --label 123456789012345678901234567890123
refused "label" --dir r5 --label ""
refused "label" --dir r6 --label 1234567890123456789012345678901 --slots 2
refused "PIN" --dir r7 --user-pin 12
refused "slots" --dir r8 --slots 17
refused "--blank must be 1..15" --dir r9 --blank 16
refused "--blank must be 1..13" --dir r9 --slots 3 --blank 14
refused "--blank must be 1..14" --dir r9 --label a --label b --blank 15
for d in r1 r2 r3 r4 r5 r6 r7 r8 r9; do
  [ ! -e "$d" ] || fail "refusal left $d behind"
done

# --- a truncated import is refused whole, not published partial (#105) ---
"$OSSL" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc \
  -subj /CN=demo -keyout t105.key -out t105.crt 2>/dev/null || fail "req -x509"
cat t105.crt t105.key > ok105.pem
sed '$d' ok105.pem > short105.pem
refused "incomplete or malformed PEM block" --dir t105a --import short105.pem
cat t105.key t105.crt > ok105r.pem
sed '$d' ok105r.pem > short105r.pem
refused "incomplete or malformed PEM block" --dir t105b --import short105r.pem
for d in t105a t105b; do
  [ ! -e "$d" ] || fail "refusal left $d behind"
done
"$CTL" token new --dir t105ok --import ok105.pem > t105ok.out || fail "complete pair refused"
for want in "private key +EC +ok105 " "certificate +X.509 +ok105 "; do
  grep -Eq "$want" t105ok.out || fail "no object: $want"
done
"$CTL" token new --dir t105cert --import t105.crt > t105cert.out || fail "single certificate refused"
grep -Eq "certificate +X.509 +t105 " t105cert.out || fail "no certificate object"
# --- a truncated opening line is refused, not skipped as EOF (#105 follow-up) ---
{ cat t105.crt; printf '%s' '-----BEGIN PRIVATE KEY--'; } > head105.pem
refused "incomplete or malformed PEM block" --dir t105c --import head105.pem
{ cat t105.crt; printf '%s\n' '-----BEGIN PRIVATE KEY--'; } > head105n.pem
refused "incomplete or malformed PEM block" --dir t105d --import head105n.pem
{ cat t105.crt; printf '%s' '-----BEGIN PRIVATE'; } > head105m.pem
refused "incomplete or malformed PEM block" --dir t105e --import head105m.pem
for d in t105c t105d t105e; do
  [ ! -e "$d" ] || fail "refusal left $d behind"
done

{ cat ok105.pem; printf '\n  \n'; } > ws105.pem
"$CTL" token new --dir t105ws --import ws105.pem > t105ws.out || fail "trailing whitespace refused"
for want in "private key +EC +ws105 " "certificate +X.509 +ws105 "; do
  grep -Eq "$want" t105ws.out || fail "no object: $want"
done

# --- labels that collide once padded are refused (#113) ---
refused "padded to 32 spaces" --dir t113a --label 'ci ' --label ci
[ ! -e t113a ] || fail "refusal left t113a behind"
"$CTL" token new --dir t113ok --label 'a b' --label 'a c' > t113ok.out || fail "distinct labels refused"
grep -qF 'labels = ["a b", "a c"]' t113ok/haskoki.toml || fail "the labels are not in haskoki.toml"
"$CTL" token new --dir t113blank --label ci --blank 2 > t113blank.out || fail "blank slots refused"

# --- more tokens, and a config whose labels are not those of the store -----
"$CTL" token new --dir three --label ci --slots 3 > three.out || fail "token new --slots"
grep -q 'slot 0 "ci" slot 1 "ci-2" slot 2 "ci-3"$' three.out \
  || { cat three.out; fail "--slots does not name ci, ci-2, ci-3 from slot 0"; }
sed 's/"ci"/"renamed"/' three/haskoki.toml > three/renamed.toml
cp three/token.sqlite three.before
# The label of the store serves; both checks tell the user who edited it.
want='the token in slot 0 is named "ci", not "renamed"'
"$CTL" store check --path three/token.sqlite --config three/renamed.toml > check.out 2>&1 \
  || { cat check.out; fail "store check refuses a renamed slot 0"; }
grep -qF "$want" check.out || { cat check.out; fail "store check does not name both labels"; }
"$CTL" config check --config three/renamed.toml > check.out || fail "config check"
grep -qF "note: $want" check.out || { cat check.out; fail "config check does not name both labels"; }
cmp -s three.before three/token.sqlite || fail "a check changed the store"
"$CTL" config check --config three/haskoki.toml > check.out || fail "config check"
! grep -q 'note:' check.out || { cat check.out; fail "a note about a matching config"; }

# A label that the locale cannot print does not stop the tool.
if command -v pkcs11-tool > /dev/null; then
  "$CTL" token new --dir umlaut > /dev/null || fail "token new --dir umlaut"
  (. "$WORK/umlaut/env.sh" && pkcs11-tool --module "$HASKOKI_MODULE" --init-token \
    --label "Müller" --so-pin 5678) > init.out 2>&1 || { cat init.out; fail "a new label for slot 0"; }
  for look in "token show --dir umlaut" "config check --config umlaut/haskoki.toml"; do
    # shellcheck disable=SC2086
    LC_ALL=C.UTF-8 "$CTL" $look > look.out 2>&1 || { cat look.out; fail "$look"; }
    grep -qF '"Müller"' look.out || { cat look.out; fail "$look: no label"; }
    # shellcheck disable=SC2086
    LC_ALL=C "$CTL" $look > look.out 2>&1 || { cat look.out; fail "$look with LC_ALL=C"; }
    grep -qF '"M?ller"' look.out || { cat look.out; fail "$look with LC_ALL=C: no label"; }
  done
fi

# --- blank tokens: the client sets them up ---------------------------------
"$CTL" token new --dir blank --label ci --blank 2 > blank.out || fail "token new --blank"
grep -q 'slot 0 "ci" slot 1 blank slot 2 blank$' blank.out || { cat blank.out; fail "--blank does not name slots 1 and 2"; }
"$CTL" token show --dir blank > look.out || fail "token show with blank tokens"
grep -qx 'slot 1: blank token, C_InitToken makes it ready' look.out || { cat look.out; fail "token show: no blank token"; }
"$CTL" token show --dir blank --json | grep -q '"initialized":false' || fail "token show --json: no blank token"
"$CTL" store check --dir blank > check.out || { cat check.out; fail "store check with blank tokens"; }
grep -q '^blank: 0000000000000002 0000000000000003$' check.out || { cat check.out; fail "store check: no blank token"; }
"$CTL" config check --config blank/haskoki.toml > check.out 2>&1 || { cat check.out; fail "config check with blank tokens"; }
grep -qx config-ok check.out && [ "$(wc -l < check.out)" -eq 1 ] || { cat check.out; fail "config check: a note about blank tokens"; }
if command -v pkcs11-tool > /dev/null; then
  (
    . "$WORK/blank/env.sh"
    p11() { pkcs11-tool --module "$HASKOKI_MODULE" "$@" > init.out 2>&1 || { cat init.out; exit 1; }; }
    p11 --slot-index 1 --init-token --label mine --so-pin 87654321
    p11 --token-label mine --init-pin --login --login-type so --so-pin 87654321 --pin 4321
    p11 --token-label mine --login --pin 4321 --keygen --key-type AES:32 --label k
  ) || fail "pkcs11-tool does not set up the blank token"
  "$CTL" token show --dir blank > look.out || fail "token show after C_InitToken"
  grep -q '^slot 1: token "mine"$' look.out || { cat look.out; fail "the token has no name"; }
  "$CTL" config check --config blank/haskoki.toml > check.out 2>&1 || { cat check.out; fail "config check after C_InitToken"; }
  ! grep -q 'note:' check.out || { cat check.out; fail "a note about a token that was blank"; }
  "$CTL" token reset --dir blank && "$CTL" token show --dir blank | grep -q '^slot 1: blank' \
    || fail "token reset does not make it blank again"
fi

# --- a moved token, and a program that does not get HASKOKI_CONFIG ----------
"$CTL" token new --dir place/one --label moved > /dev/null || fail "token new --dir place/one"
mkdir -p home/.config elsewhere && mv place/one home/.config/haskoki || fail "mv"
(cd elsewhere && env -i HOME="$WORK/home" "$CTL" token show) > moved.out || fail "token show without HASKOKI_CONFIG"
grep -qF 'token "moved"' moved.out || { cat moved.out; fail "the moved token is not the one in ~/.config/haskoki"; }
if command -v pkcs11-tool > /dev/null; then
  MODULE=$(. three/env.sh && echo "$HASKOKI_MODULE")
  (cd elsewhere && env -i HOME="$WORK/home" "$(command -v pkcs11-tool)" --module "$MODULE" -L) > moved.out \
    || { cat moved.out; fail "pkcs11-tool without HASKOKI_CONFIG"; }
  grep -Eq 'token label +: moved$' moved.out || { cat moved.out; fail "the module does not read ~/.config/haskoki"; }
fi
[ -z "$(ls -A elsewhere)" ] || fail "a store in the working directory"
# A set-uid program does not take the file from its caller.
if [ "$(id -u)" = 0 ] && command -v setpriv > /dev/null; then
  cp "$CTL" suid-ctl && chmod 4755 suid-ctl && chmod 755 . || fail "suid-ctl"
  asked() { HOME=/ HASKOKI_CONFIG="$WORK/three/haskoki.toml" "$@" token show > suid.out 2>&1; }
  asked ./suid-ctl || { cat suid.out; fail "token show with HASKOKI_CONFIG"; }
  ! asked setpriv --reuid 65534 --regid 65534 --clear-groups ./suid-ctl \
    || { cat suid.out; fail "a set-uid program reads HASKOKI_CONFIG"; }
  grep -q "set HASKOKI_CONFIG" suid.out || { cat suid.out; fail "set-uid: another failure"; }
fi

# --- why a token does not open ---------------------------------------------
# `config check` says the same as the module, and starts the module.
"$CTL" config check --config "a token/haskoki.toml" > check.out 2>&1 || { cat check.out; fail "config check"; }
grep -qx config-ok check.out || { cat check.out; fail "config check: want config-ok alone"; }
[ "$(wc -l < check.out)" -eq 1 ] || { cat check.out; fail "config check: a note"; }
OPENSSL_MODULES=/nonexistent "$CTL" config check --config "a token/haskoki.toml" > check.out 2>&1 \
  && fail "config check without the legacy provider"
grep -q '^haskoki: C_Initialize fails: .*ossl-modules' check.out \
  || { cat check.out; fail "no reason for a crypto part that does not start"; }
if command -v pkcs11-tool > /dev/null; then
  says() { # config reason
    HASKOKI_CONFIG=$1 HASKOKI_TRACE="$WORK/why.jsonl" pkcs11-tool --module "$MODULE" -L > client.out 2>&1 \
      && fail "$1 opens"
    grep -F "haskoki: C_Initialize fails: " client.out | grep -qF -- "$2" \
      || { cat client.out; fail "$1: no line with: $2"; }
    "$CTL" config check --config "$1" > check.out 2>&1 && fail "config check accepts $1"
    grep -qF -- "$2" check.out || { cat check.out; fail "config check $1: no line with: $2"; }
    echo "says: $2"
  }
  MODULE=$(. "a token/env.sh" && echo "$HASKOKI_MODULE")
  says "$WORK/none.toml" "none.toml: cannot be read: No such file or directory"
  printf '[storage]\nkind = "sqlit"\n' > kind.toml
  says "$WORK/kind.toml" "kind.toml: storage.kind must be"
  printf '[storage]\nkind = "sqlite"\npath = "nowhere/t.sqlite"\n' > nodir.toml
  says "$WORK/nodir.toml" "there is no directory $WORK/nowhere"
  sed 's|token.sqlite|three/token.sqlite|' three/haskoki.toml | sed 's/, "ci-3"//; s/, "1234"\]/]/; s/, "5678"\]/]/' > fewer.toml
  says "$WORK/fewer.toml" 'token 3 ("ci-3" in slot 2)'
  [ "$(grep -c '"function":"C_Initialize"' why.jsonl)" -eq 4 ] || { cat why.jsonl; fail "want 4 trace lines"; }
fi

# --- seeded and imported keys ----------------------------------------------
# Keys as users have them: PKCS#8 and the traditional RSA and EC forms, a
# certificate named after its key and one that is not.
q() { "$OSSL" "$@" > /dev/null 2>&1 || fail "openssl $*"; }
# The pinned openssl command has no config file of its own.
printf '[req]\ndistinguished_name = dn\n[dn]\n' > req.cnf
q genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out app.pem
q req -config req.cnf -x509 -new -key app.pem -subj /CN=app -days 2 -out app.crt
q genrsa -traditional -out legacy.key 3072
q ecparam -name secp384r1 -genkey -out ec.key
q req -config req.cnf -x509 -new -key ec.key -subj /CN=server -days 2 -out server-cert.pem
q genpkey -algorithm ED25519 -out ed.pem
"$CTL" token new --dir full --label ci --user-pin "it's 9 long" --seed-keys \
  --import app.pem app.crt legacy.key --import ec.key server-cert.pem ed.pem \
  > full.out || fail "token new with keys refused"
cat full.out
grep -q 'tokens: *slot 0 "ci"$' full.out || fail "want exactly one token, ci in slot 0"
for want in "private key +RSA +seed-rsa +01" "certificate +X.509 +seed-rsa +01" \
    "private key +EC +seed-ec +02" "certificate +X.509 +seed-ec +02" \
    "private key +Ed25519 +seed-ed25519 +03" "secret key +AES +seed-aes +04" \
    "private key +RSA +app +617070" "certificate +X.509 +app +617070" \
    "private key +RSA +legacy +6c6567616379" "private key +EC +ec +6563" \
    "certificate +X.509 +ec +6563" "private key +Ed25519 +ed +6564"; do
  grep -Eq "$want" full.out || fail "no object: $want"
done

# A certificate that does not fit the key of its name, and two keys with one
# label: refused.
cp app.crt legacy.crt
refused "does not belong" --dir r9 --import legacy.key legacy.crt
mkdir other && cp ed.pem other/ed.pem
refused "label \"ed\"" --dir r10 --import ed.pem other/ed.pem
cp ec.key seed-ec.key
refused "seed-ec" --dir r11 --seed-keys --import seed-ec.key
for d in r9 r10 r11; do
  [ ! -e "$d" ] || fail "refusal left $d behind"
done
# Refused by the module, after the store exists: nothing is left either.
# (The system openssl may not have this curve.)
"${OPENSSL4_BIN:-/opt/openssl/bin/openssl}" ecparam -name secp112r1 -genkey -noout \
  -out small.key || fail "openssl ecparam"
refused "C_CreateObject" --dir r12 --import small.key
[ ! -e r12 ] || fail "refusal left r12 behind"
mkdir empty
refused "C_CreateObject" --dir empty --import small.key
[ -d empty ] && [ -z "$(ls -A empty)" ] || fail "the given empty directory changed"

# --- distinct seeds on selected tokens (#125) --------------------------------
refused "no such token" --dir s125a --label primary --label standby --seed-token spare
refused 'two --seed-token options name "primary"' --dir s125b --label primary --label standby \
  --seed-token primary --seed-token primary
refused "blank token name" --dir s125c --label primary --seed-token ""
refused "not both" --dir s125d --label primary --label standby --seed-keys --seed-token primary
# Seeding the first token refuses an import that repeats a seed label for
# the same kind, like --seed-keys does; nothing is written. A lone
# certificate under an ed25519 seed label stays legal (the seed set has no
# certificate of that label), as does seeding only another token.
q genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out seed-rsa.key
q req -config req.cnf -x509 -new -key seed-rsa.key -subj /CN=seed -days 2 -out seed-rsa.crt
cat seed-rsa.key seed-rsa.crt > seed-rsa.pem
refused 'two private keys would get the label "seed-rsa"' --dir s125e --label primary \
  --label standby --seed-token primary --import seed-rsa.pem
cp server-cert.pem seed-ec.crt
refused 'two certificates would get the label "seed-ec"' --dir s125f --label primary \
  --label standby --seed-token primary --import seed-ec.crt
cp server-cert.pem seed-ed25519.pem
"$CTL" token new --dir s125g --label primary --label standby --seed-token primary \
  --import seed-ed25519.pem > s125g.out || fail "lone seed-ed25519 certificate refused"
grep -Eq "certificate +X.509 +seed-ed25519" s125g.out || fail "no lone certificate"
grep -Eq "private key +Ed25519 +seed-ed25519" s125g.out || fail "no ed25519 seed key"
"$CTL" token new --dir s125h --label primary --label standby --seed-token standby \
  --import seed-rsa.pem > s125h.out || fail "seed on another token refused"
for d in s125a s125b s125c s125d s125e s125f; do
  [ ! -e "$d" ] || fail "refusal left $d behind"
done
"$CTL" token new --dir failover --label primary --label standby --label spare \
  --seed-token primary --seed-token standby > failover.out || fail "seed-token refused"
grep -q 'objects on "primary"' failover.out || fail "no primary section"
grep -q 'objects on "standby"' failover.out || fail "no standby section"
! grep -q 'objects on "spare"' failover.out || fail "spare was seeded"
"$CTL" token show --dir failover > failover.show || fail "token show of failover"
grep -qF 'slot 2: token "spare", no objects' failover.show || fail "spare has objects"
[ "$(grep -c 'id 01' failover.show)" -eq 6 ] || fail "ID 01 not on both tokens"
[ "$(grep -c 'id 02' failover.show)" -eq 6 ] || fail "ID 02 not on both tokens"
[ "$(grep -c 'id 03' failover.show)" -eq 4 ] || fail "ID 03 not on both tokens"
[ "$(grep -c 'id 04' failover.show)" -eq 2 ] || fail "ID 04 not on both tokens"
if command -v pkcs11-tool > /dev/null 2>&1; then
  (
    . "$WORK/failover/env.sh"
    pkcs11-tool --module "$HASKOKI_MODULE" --token-label primary --login \
      --pin "$HASKOKI_USER_PIN" --read-object --type cert --label seed-ec -o p125.der > /dev/null ||
      exit 1
    pkcs11-tool --module "$HASKOKI_MODULE" --token-label standby --login \
      --pin "$HASKOKI_USER_PIN" --read-object --type cert --label seed-ec -o s125.der > /dev/null ||
      exit 1
  ) || fail "cannot read both EC certificates"
  "$OSSL" x509 -inform DER -in p125.der -pubkey -noout > p125.pub || fail "pubkey primary"
  "$OSSL" x509 -inform DER -in s125.der -pubkey -noout > s125.pub || fail "pubkey standby"
  cmp -s p125.pub s125.pub && fail "both tokens share one EC key"
  cp p125.der p125.orig; cp s125.der s125.orig
  printf 'signed for failover' > msg125
  (
    . "$WORK/failover/env.sh"
    pkcs11-tool --module "$HASKOKI_MODULE" --token-label primary --login \
      --pin "$HASKOKI_USER_PIN" --sign -m ECDSA-SHA256 --signature-format openssl \
      --id 02 -i msg125 -o sig125p > /dev/null || exit 1
    pkcs11-tool --module "$HASKOKI_MODULE" --token-label standby --login \
      --pin "$HASKOKI_USER_PIN" --sign -m ECDSA-SHA256 --signature-format openssl \
      --id 02 -i msg125 -o sig125s > /dev/null || exit 1
  ) || fail "cannot sign on both tokens"
  q dgst -sha256 -verify p125.pub -signature sig125p msg125
  q dgst -sha256 -verify s125.pub -signature sig125s msg125
  "$OSSL" dgst -sha256 -verify s125.pub -signature sig125p msg125 > /dev/null 2>&1 &&
    fail "primary signature verifies with standby key"
  "$OSSL" dgst -sha256 -verify p125.pub -signature sig125s msg125 > /dev/null 2>&1 &&
    fail "standby signature verifies with primary key"
  echo "distinct seeds verify only with their own key: ok"
  "$CTL" live --dir failover set --slot 0 token_present false > /dev/null ||
    fail "cannot remove primary"
  (
    . "$WORK/failover/env.sh"
    pkcs11-tool --module "$HASKOKI_MODULE" --token-label standby --login \
      --pin "$HASKOKI_USER_PIN" --list-objects > standby125.out || exit 1
    grep -Eq "label: +seed-ec\$" standby125.out || exit 1
    pkcs11-tool --module "$HASKOKI_MODULE" --token-label standby --login \
      --pin "$HASKOKI_USER_PIN" --sign -m ECDSA-SHA256 --signature-format openssl \
      --id 02 -i msg125 -o sig125f > /dev/null || exit 1
  ) || fail "standby unusable after primary removed"
  q dgst -sha256 -verify s125.pub -signature sig125f msg125
  echo "standby survives primary removal: ok"
  "$CTL" live --dir failover clear > /dev/null || fail "cannot clear live rule"
  "$CTL" token reset --dir failover || fail "token reset of failover"
  (
    . "$WORK/failover/env.sh"
    pkcs11-tool --module "$HASKOKI_MODULE" --token-label primary --login \
      --pin "$HASKOKI_USER_PIN" --read-object --type cert --label seed-ec -o p125.new > /dev/null ||
      exit 1
    pkcs11-tool --module "$HASKOKI_MODULE" --token-label standby --login \
      --pin "$HASKOKI_USER_PIN" --read-object --type cert --label seed-ec -o s125.new > /dev/null ||
      exit 1
  ) || fail "cannot reread certificates after reset"
  cmp -s p125.orig p125.new || fail "reset regenerated primary"
  cmp -s s125.orig s125.new || fail "reset regenerated standby"
  echo "reset restores both tokens without regeneration: ok"
else
  echo "NOT RUN: #125 pkcs11-tool legs (no pkcs11-tool)"
fi

# --- token show and reset ----------------------------------------------------
"$CTL" token show --dir full > show.out || fail "token show"
cat show.out
for want in 'slot 0: token "ci"' 'private key +RSA 2048 +label "seed-rsa" +id 01 +private +decrypt,sign,sign-recover,unwrap' \
    'public key +EC P-256 +label "seed-ec" +id 02 +public +verify' \
    'certificate +X.509 +label "app" +id 617070' 'secret key +AES 256 +label "seed-aes" +id 04 +private' \
    'private key +RSA 3072 +label "legacy"'; do
  grep -Eq "$want" show.out || fail "token show: no line: $want"
done
# The key material stays in the store.
"$CTL" token show --dir full --json > show.json || fail "token show --json"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert len(d["tokens"][0]["objects"]) > 10' \
  show.json 2>/dev/null || grep -q '"objects":\[{' show.json || fail "token show --json"
(. "$WORK/full/env.sh" && "$CTL" token show) > show.env || fail "token show with HASKOKI_CONFIG"
cmp -s show.out show.env || fail "token show differs with HASKOKI_CONFIG"
if command -v pkcs11-tool > /dev/null 2>&1; then
  (
    . "$WORK/full/env.sh"
    pkcs11-tool --module "$HASKOKI_MODULE" --token-label ci --login \
      --pin "$HASKOKI_USER_PIN" --delete-object --type privkey --label seed-rsa > /dev/null 2>&1
  ) || fail "pkcs11-tool cannot delete a key"
  "$CTL" token show --dir full > show.changed || fail "token show after the delete"
  cmp -s show.out show.changed && fail "the delete did not reach the store"
  "$CTL" token reset --dir full || fail "token reset"
  "$CTL" token show --dir full > show.reset || fail "token show after reset"
  cmp -s show.out show.reset || fail "reset does not give the new token back"
  echo "token reset: ok"
else
  "$CTL" token reset --dir full || fail "token reset"
fi
# A damaged saved copy: reset refuses and the token stays as it is (#106).
cp full/token.sqlite.pristine full/pristine.good
: > full/token.sqlite.pristine
"$CTL" token reset --dir full > reset.bad 2>&1
RC=$?
[ "$RC" -eq 1 ] || fail "want exit 1 for a zero-byte copy, got $RC"
grep -qF "token.sqlite.pristine" reset.bad || { cat reset.bad; fail "reset does not name the saved copy"; }
[ ! -e full/token.sqlite.reset ] || fail "a refused reset left a staged copy"
"$CTL" token show --dir full > show.kept || fail "token show after a refused reset"
cmp -s show.out show.kept || fail "a refused reset changed the token"
"$CTL" config check --config full/haskoki.toml > check.kept 2>&1 \
  || { cat check.kept; fail "config check after a refused reset"; }
mv full/pristine.good full/token.sqlite.pristine
"$CTL" token reset --dir full || fail "token reset after restoring the copy"
"$CTL" token show --dir full > show.again || fail "token show after the second reset"
cmp -s show.out show.again || fail "reset after restore differs"
echo "token reset refuses a damaged copy: ok"

# --- real clients ------------------------------------------------------------
. "$WORK/full/env.sh"
if command -v pkcs11-tool > /dev/null 2>&1; then
  p11() {
    pkcs11-tool --module "$HASKOKI_MODULE" --token-label ci --login \
      --pin "$HASKOKI_USER_PIN" "$@"
  }
  p11 --list-objects > objects.out || fail "pkcs11-tool cannot list"
  for l in seed-rsa seed-ec seed-ed25519 seed-aes app legacy ec ed; do
    grep -Eq "label: +$l\$" objects.out || fail "pkcs11-tool does not see $l"
  done
  printf 'signed by a test token' > msg
  # CKA_ID (pkcs11-tool picks a key by it), mechanism, public key to check
  check_sig() {
    case "$2" in
      EDDSA)
        p11 --sign -m EDDSA --id "$1" -i msg -o sig > /dev/null || fail "sign $1"
        q pkeyutl -verify -pubin -inkey "$3" -rawin -in msg -sigfile sig ;;
      ECDSA-*)
        p11 --sign -m "$2" --signature-format openssl --id "$1" -i msg -o sig \
          > /dev/null || fail "sign $1"
        q dgst -sha256 -verify "$3" -signature sig msg ;;
      *)
        p11 --sign -m "$2" --id "$1" -i msg -o sig > /dev/null || fail "sign $1"
        q dgst -sha256 -verify "$3" -signature sig msg ;;
    esac
    echo "verified: $1"
  }
  # Imports: against the files that went in.
  for k in app.pem legacy.key ec.key ed.pem; do q pkey -in "$k" -pubout -out "${k%.*}.pub"; done
  check_sig 617070 SHA256-RSA-PKCS app.pub
  check_sig 6c6567616379 SHA256-RSA-PKCS legacy.pub
  check_sig 6563 ECDSA-SHA256 ec.pub
  check_sig 6564 EDDSA ed.pub
  # Seeds: against the certificates the token holds.
  for k in seed-rsa seed-ec; do
    p11 --read-object --type cert --label "$k" -o "$k.der" > /dev/null || fail "read $k"
    "$OSSL" x509 -inform DER -in "$k.der" -pubkey -noout > "$k.pub" || fail "pubkey $k"
    q verify -check_ss_sig -CAfile "$k.der" "$k.der"
    q x509 -inform DER -in "$k.der" -noout -checkend $((3650 * 24 * 3600))
  done
  check_sig 01 SHA256-RSA-PKCS seed-rsa.pub
  check_sig 02 ECDSA-SHA256 seed-ec.pub
  p11 --sign -m EDDSA --id 03 -i msg -o sig > /dev/null || fail "sign seed-ed25519"
  p11 --verify -m EDDSA --id 03 -i msg --signature-file sig \
    | grep -q "Signature is valid" || fail "verify seed-ed25519"
  IV=000102030405060708090a0b0c0d0e0f
  p11 --encrypt -m AES-CBC-PAD --iv "$IV" --id 04 -i msg -o enc > /dev/null \
    || fail "AES encrypt"
  p11 --decrypt -m AES-CBC-PAD --iv "$IV" --id 04 -i enc -o dec > /dev/null \
    || fail "AES decrypt"
  cmp -s msg dec || fail "AES round trip"
  echo "pkcs11-tool: ok"
else
  echo "NOT RUN: pkcs11-tool legs (no pkcs11-tool)"
fi

if command -v ssh-keygen > /dev/null 2>&1; then
  ssh-keygen -D "$HASKOKI_MODULE" > ssh.out || fail "ssh-keygen -D"
  grep -q '^ssh-rsa ' ssh.out && grep -q '^ecdsa-sha2-' ssh.out \
    || fail "ssh-keygen -D lists no RSA and ECDSA keys"
  echo "ssh-keygen -D: ok"
else
  echo "NOT RUN: ssh-keygen leg (no ssh-keygen)"
fi

if command -v p11-kit > /dev/null 2>&1; then
  mkdir -p xdg/pkcs11/modules && cp full/haskoki.module xdg/pkcs11/modules/
  XDG_CONFIG_HOME="$WORK/xdg" p11-kit list-modules > p11kit.out || fail "p11-kit"
  grep -Eq 'token: +ci$' p11kit.out || fail "p11-kit does not show the token"
  echo "p11-kit: ok"
else
  echo "NOT RUN: p11-kit leg (no p11-kit)"
fi

PROVIDER="/usr/lib/$(uname -m)-linux-gnu/ossl-modules/pkcs11.so"
if [ -f "$PROVIDER" ] && [ -x /usr/bin/openssl ] && [ -f seed-ec.pub ]; then
  printf 'signed through the provider' > msg2
  OPENSSL_CONF="$WORK/full/openssl.cnf" /usr/bin/openssl dgst -sha256 \
    -sign 'pkcs11:token=ci;object=seed-ec;type=private' -out sig2 msg2 \
    || fail "pkcs11-provider sign"
  q dgst -sha256 -verify seed-ec.pub -signature sig2 msg2
  echo "pkcs11-provider: ok"
else
  echo "NOT RUN: pkcs11-provider leg (no pkcs11-provider)"
fi

echo "PASS: test-token-new.sh"
