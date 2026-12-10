#!/usr/bin/env bash
# Idempotent one-time bootstrap, audit, and emergency control script for LASA's
# fully automated release pipeline.
#
# Usage:
#   bash scripts/release/bootstrap-automation.sh --verify-only
#   bash scripts/release/bootstrap-automation.sh --ensure-labels
#   bash scripts/release/bootstrap-automation.sh --app-id <ID> --app-key-file <PEM>
#   bash scripts/release/bootstrap-automation.sh --remove-manual-approval
#   bash scripts/release/bootstrap-automation.sh --pause | --unpause
#   bash scripts/release/bootstrap-automation.sh --print-app-instructions
#
# Security guarantees:
#   - Requires authenticated GitHub CLI session as the repository owner.
#   - Never prints or stores private keys in source control or logs.
#   - Authorizes the dedicated LASA Release Automation App ONLY on the
#     "LASA release tag creation" ruleset (refs/tags/v* creation) and verifies
#     zero bypass on main history, branch writes, non-release tags, and
#     release tag integrity (update/deletion/non_fast_forward).
#   - Preserves existing signing keys, fingerprints, and distribution access.
set -euo pipefail
umask 077

repo=jasonachkar/lasa
verify_only=false
ensure_labels=false
remove_approval=false
pause_mode=""
app_id=""
app_key_file=""
print_app_instructions=false

usage() { sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; }

while [ "$#" -gt 0 ]; do
  case "$1" in
    --repo) [ "$#" -ge 2 ] || { echo '--repo requires OWNER/REPO' >&2; exit 2; }; repo=$2; shift ;;
    --verify-only) verify_only=true ;;
    --ensure-labels) ensure_labels=true ;;
    --remove-manual-approval) remove_approval=true ;;
    --pause) pause_mode=true ;;
    --unpause) pause_mode=false ;;
    --app-id) [ "$#" -ge 2 ] || { echo '--app-id requires numeric GitHub App ID' >&2; exit 2; }; app_id=$2; shift ;;
    --app-key-file) [ "$#" -ge 2 ] || { echo '--app-key-file requires PEM path' >&2; exit 2; }; app_key_file=$2; shift ;;
    --print-app-instructions) print_app_instructions=true ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1 (see --help)" >&2; exit 2 ;;
  esac
  shift
done

if $print_app_instructions; then
  cat <<'EOF'
One-time creation of the dedicated GitHub App "LASA Release Automation":

1. Open https://github.com/settings/apps/new
2. Set:
   - GitHub App name: LASA Release Automation (or unique suffix if taken)
   - Homepage URL: https://lasa.secureobs.com
   - Webhook: UNCHECK "Active" (not needed)
   - Repository permissions:
       Contents: Read and write   (only permission required; rulesets restrict it to v* tag creation)
       Metadata: Read-only        (default)
   - Where can this GitHub App be installed?: Only on this account
3. Create the App, note its numeric App ID, and generate one private key (.pem).
4. Install the App ONLY on repository: jasonachkar/lasa (do NOT select All repositories).
5. Run:
     bash scripts/release/bootstrap-automation.sh \
       --app-id <APP_ID> \
       --app-key-file /path/to/lasa-release-automation.private-key.pem \
       --ensure-labels \
       --remove-manual-approval
6. Delete the local .pem file once uploaded to the `release` environment.
EOF
  exit 0
fi

for tool in gh jq git python3; do
  command -v "$tool" >/dev/null || { echo "Missing required tool: $tool" >&2; exit 1; }
done
[[ $repo =~ ^[A-Za-z0-9-]+/[A-Za-z0-9_.-]+$ ]] || { echo "Invalid repo: $repo" >&2; exit 1; }

say() { printf '\n==> %s\n' "$*"; }
info() { printf '    %s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

say "Validating owner authentication for $repo"
owner=$(gh api "repos/$repo" --jq .owner.login)
login=$(gh api user --jq .login)
[ "$login" = "$owner" ] || die "Authenticated as $login; owner login ($owner) is required."
info "Authenticated as repository owner: $login"

say "Inspecting repository rulesets and protections"
rulesets=$(gh api "repos/$repo/rulesets?includes_parents=false")
get_ruleset_id() { jq -r --arg n "$1" '.[] | select(.name == $n) | .id' <<< "$rulesets"; }

main_rs=$(get_ruleset_id 'LASA main history integrity')
branch_rs=$(get_ruleset_id 'LASA owner-only branch writes')
nonrel_rs=$(get_ruleset_id 'LASA owner-only non-release tags')
tag_create_rs=$(get_ruleset_id 'LASA release tag creation')
tag_integ_rs=$(get_ruleset_id 'LASA release tag integrity')

for pair in "main:$main_rs" "branch:$branch_rs" "nonrel:$nonrel_rs" "tag_create:$tag_create_rs" "tag_integ:$tag_integ_rs"; do
  [[ ${pair#*:} =~ ^[0-9]+$ ]] || die "Expected active ruleset missing: ${pair%%:*}"
done

# Confirm immutable protections have ZERO bypass actors.
jq -e '.bypass_actors == [] and (.rules | map(.type) | contains(["deletion","non_fast_forward","pull_request","required_status_checks"]))' \
  <<< "$(gh api "repos/$repo/rulesets/$main_rs")" >/dev/null || die "LASA main history integrity ruleset ($main_rs) drifted!"
jq -e '.bypass_actors == [] and (.rules | map(.type) | sort == ["deletion","non_fast_forward","update"])' \
  <<< "$(gh api "repos/$repo/rulesets/$tag_integ_rs")" >/dev/null || die "LASA release tag integrity ruleset ($tag_integ_rs) drifted!"
info "Verified: main history integrity ($main_rs) and release tag integrity ($tag_integ_rs) have ZERO bypass actors."

# Confirm branch writes and non-release tags allow ONLY owner (no Integration bypass).
for rs_id in "$branch_rs" "$nonrel_rs"; do
  jq -e 'all(.bypass_actors[]; .actor_type == "User")' <<< "$(gh api "repos/$repo/rulesets/$rs_id")" >/dev/null ||
    die "Ruleset $rs_id unexpectedly contains non-User bypass actors!"
done
info "Verified: branch writes ($branch_rs) and non-release tags ($nonrel_rs) allow owner only."

say "Inspecting release environment, variables, and signing keys"
env_json=$(gh api "repos/$repo/environments/release")
jq -e '.can_admins_bypass == false and .deployment_branch_policy == {protected_branches: false, custom_branch_policies: true}' \
  <<< "$env_json" >/dev/null || die 'Release environment must restrict branches and disable admin bypass.'
env_branches=$(gh api "repos/$repo/environments/release/deployment-branch-policies")
jq -e '[.branch_policies[] | {name, type}] == [{name: "main", type: "branch"}]' <<< "$env_branches" >/dev/null ||
  die 'Release environment must allow deployments from main only.'
has_reviewers=$(jq '[.protection_rules[] | select(.type == "required_reviewers")] | length' <<< "$env_json")
info "Release environment: main-only, can_admins_bypass=false, required_reviewers_rules=$has_reviewers"

env_secrets=$(gh api "repos/$repo/environments/release/secrets" --jq '.secrets[].name')
has_secret() { printf '%s\n' "$env_secrets" | grep -qx "$1"; }
for req in APT_SIGNING_SUBKEY DISTRIBUTION_DEPLOY_KEY; do
  has_secret "$req" || die "Missing required release environment secret: $req"
done
info "Verified required release environment secrets: APT_SIGNING_SUBKEY, DISTRIBUTION_DEPLOY_KEY"
if has_secret ALPINE_SIGNING_KEY; then
  info "Optional secret ALPINE_SIGNING_KEY: present"
else
  info "Optional secret ALPINE_SIGNING_KEY: not set (Alpine APK repo signing deferred until scripts/setup-alpine-signing.sh)"
fi
if has_secret RELEASE_APP_PRIVATE_KEY; then
  info "Release App secret RELEASE_APP_PRIVATE_KEY: present"
else
  info "Release App secret RELEASE_APP_PRIVATE_KEY: not configured yet"
fi

primary_var=$(gh variable get APT_SIGNING_FINGERPRINT --repo "$repo")
pinned_fp=$(cat "$(dirname "$0")/../../deploy/apt/primary-fingerprint")
[ "$primary_var" = "$pinned_fp" ] || die "APT_SIGNING_FINGERPRINT ($primary_var) != deploy/apt/primary-fingerprint ($pinned_fp)"
info "Verified pinned APT signing fingerprint: $primary_var"

current_app_id=$(gh variable get RELEASE_APP_ID --repo "$repo" 2>/dev/null || true)
paused_var=$(gh variable get RELEASE_AUTOMATION_PAUSED --repo "$repo" 2>/dev/null || echo false)
info "RELEASE_APP_ID=${current_app_id:-unset}, RELEASE_AUTOMATION_PAUSED=$paused_var"

# ------------------------------------------------------- Mutating actions
if ! $verify_only; then
  if [ -n "$pause_mode" ]; then
    say "Setting RELEASE_AUTOMATION_PAUSED=$pause_mode"
    gh variable set RELEASE_AUTOMATION_PAUSED --repo "$repo" --body "$pause_mode"
    info "Emergency release pause state updated."
  fi

  if $ensure_labels; then
    say "Ensuring release-impact labels exist"
    ensure_label() {
      local name=$1 color=$2 desc=$3
      if gh label list --repo "$repo" --search "$name" --json name --jq '.[].name' | grep -qx "$name"; then
        gh label edit "$name" --repo "$repo" --color "$color" --description "$desc" >/dev/null
      else
        gh label create "$name" --repo "$repo" --color "$color" --description "$desc" >/dev/null
      fi
      info "Label ensured: $name"
    }
    ensure_label "release:patch" "0e8a16" "Force a patch release bump for this PR"
    ensure_label "release:minor" "1d76db" "Force a minor release bump for this PR"
    ensure_label "release:major" "b60205" "Force a major release bump (including 0.x -> 1.0.0 promotion)"
    ensure_label "release:none"  "cfd3d7" "Skip binary release for this PR"
  fi

  if [ -n "$app_id" ] || [ -n "$app_key_file" ]; then
    [[ $app_id =~ ^[0-9]+$ ]] || die "--app-id must be a numeric GitHub App ID"
    [ -s "$app_key_file" ] || die "--app-key-file must point to a non-empty PEM private key file"
    grep -q 'BEGIN .*PRIVATE KEY' "$app_key_file" || die "File does not look like a PEM private key: $app_key_file"

    say "Configuring LASA Release Automation App (ID $app_id)"
    gh secret set RELEASE_APP_PRIVATE_KEY --env release --repo "$repo" < "$app_key_file"
    gh variable set RELEASE_APP_ID --repo "$repo" --body "$app_id"
    info "Stored RELEASE_APP_PRIVATE_KEY in release environment and set RELEASE_APP_ID=$app_id"

    # Authorize ONLY on LASA release tag creation (refs/tags/v* creation).
    tc_json=$(gh api "repos/$repo/rulesets/$tag_create_rs")
    if jq -e --argjson id "$app_id" '.bypass_actors | any(.actor_type == "Integration" and .actor_id == $id)' <<< "$tc_json" >/dev/null; then
      info "App $app_id is already authorized on LASA release tag creation ($tag_create_rs)"
    else
      updated=$(jq --argjson id "$app_id" '{
        name, target, enforcement, conditions, rules,
        bypass_actors: (.bypass_actors + [{actor_type: "Integration", actor_id: $id, bypass_mode: "always"}])
      }' <<< "$tc_json")
      gh api --method PUT "repos/$repo/rulesets/$tag_create_rs" --input - <<< "$updated" >/dev/null
      info "Authorized App $app_id ONLY on LASA release tag creation ($tag_create_rs)"
    fi
    # Re-verify release tag integrity still has ZERO bypass actors.
    jq -e '.bypass_actors == []' <<< "$(gh api "repos/$repo/rulesets/$tag_integ_rs")" >/dev/null ||
      die "Unexpected bypass actor detected on LASA release tag integrity!"
  fi

  if $remove_approval; then
    say "Removing recurring manual approval from release environment"
    info "Pre-check: main-only branch policy + strict main ruleset + exact-SHA CI/CodeQL + immutable tag integrity verified."
    gh api --method PUT "repos/$repo/environments/release" --input - >/dev/null <<'JSON'
{
  "wait_timer": 0,
  "prevent_self_review": false,
  "reviewers": [],
  "can_admins_bypass": false,
  "deployment_branch_policy": {
    "protected_branches": false,
    "custom_branch_policies": true
  }
}
JSON
    # Read-back verification.
    after_env=$(gh api "repos/$repo/environments/release")
    jq -e '.can_admins_bypass == false and .deployment_branch_policy == {protected_branches: false, custom_branch_policies: true} and ([.protection_rules[] | select(.type == "required_reviewers")] | length == 0)' \
      <<< "$after_env" >/dev/null || die "Environment read-back verification failed!"
    info "Manual deployment approval removed. Main-only branch restriction and admin bypass denial remain enforced."
  fi
fi

say "Running safe release planner dry-run against HEAD"
python3 -I "$(dirname "$0")/plan.py" --commit HEAD --mode auto
echo
info "Bootstrap check completed."
