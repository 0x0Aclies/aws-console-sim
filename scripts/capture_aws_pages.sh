#!/usr/bin/env bash
# User-run helper: opens AWS Console service & sub-page URLs in your default browser
# one by one, waits for each page to render, and saves a screenshot of the active window
# to ui-refs/. Does NOT touch browser cookies, tokens, profiles, or debugging ports.
set -euo pipefail

REGION="${REGION:-eu-north-1}"
WAIT="${WAIT:-15}"
OUT_DIR="${OUT_DIR:-/home/aclies/aws-console-sim/ui-refs}"
MODES=()

for arg in "$@"; do
  case "$arg" in
    --wave1|--wave1-deep|--wave2|--wave2-only|--wave2-deep|--wave3|--wave4|--wave4-deep|--all)
      MODES+=("$arg")
      ;;
    --help|-h)
      cat <<EOF
Usage: REGION=eu-north-1 WAIT=10 $0 [flags...]
Flags (combine any):
  --wave1        Core Wave 1 landing pages (10 pages)
  --wave1-deep   Deep Wave 1 sub-pages & create wizards (IAM, S3, VPC, EC2, KMS, CloudTrail)
  --wave2-only   Core Wave 2 landing pages (7 pages)
  --wave2-deep   Deep Wave 2 sub-pages & create forms (Lambda, DynamoDB, API GW, SQS, SNS, EventBridge)
  --wave3        Wave 3: CloudWatch, Secrets Manager, SSM Parameter Store, CloudFormation
  --wave4        Wave 4: Route 53, RDS, ECR, ECS, Cognito (5 pages)
  --wave4-deep   Deep Wave 4 create forms & sub-pages (7 pages)
  --all          Everything above
EOF
      exit 0
      ;;
  esac
done

[[ ${#MODES[@]} -eq 0 ]] && MODES=("--wave1")

has_mode() {
  local want="$1"
  for m in "${MODES[@]}"; do
    [[ "$m" == "$want" || "$m" == "--all" ]] && return 0
  done
  return 1
}

PAGES=()

if has_mode "--wave1"; then
  PAGES+=(
    "home|https://${REGION}.console.aws.amazon.com/console/home?region=${REGION}"
    "iam-dashboard|https://us-east-1.console.aws.amazon.com/iam/home#/home"
    "iam-users|https://us-east-1.console.aws.amazon.com/iam/home#/users"
    "iam-roles|https://us-east-1.console.aws.amazon.com/iam/home#/roles"
    "iam-policies|https://us-east-1.console.aws.amazon.com/iam/home#/policies"
    "s3-buckets|https://s3.console.aws.amazon.com/s3/buckets?region=${REGION}"
    "vpc-vpcs|https://${REGION}.console.aws.amazon.com/vpcconsole/home?region=${REGION}#vpcs:"
    "ec2-instances|https://${REGION}.console.aws.amazon.com/ec2/home?region=${REGION}#Instances:"
    "kms-keys|https://${REGION}.console.aws.amazon.com/kms/home?region=${REGION}#/kms/keys"
    "cloudtrail-events|https://${REGION}.console.aws.amazon.com/cloudtrailv2/home?region=${REGION}#/events"
  )
fi

if has_mode "--wave1-deep"; then
  PAGES+=(
    "iam-groups|https://us-east-1.console.aws.amazon.com/iam/home#/groups"
    "iam-create-user|https://us-east-1.console.aws.amazon.com/iam/home#/users/create"
    "iam-create-role|https://us-east-1.console.aws.amazon.com/iam/home#/roles/create"
    "iam-create-policy|https://us-east-1.console.aws.amazon.com/iam/home#/policies/create"
    "s3-create-bucket|https://s3.console.aws.amazon.com/s3/bucket/create?region=${REGION}"
    "s3-bpa-account|https://s3.console.aws.amazon.com/s3/settings?region=${REGION}"
    "vpc-subnets|https://${REGION}.console.aws.amazon.com/vpcconsole/home?region=${REGION}#subnets:"
    "vpc-route-tables|https://${REGION}.console.aws.amazon.com/vpcconsole/home?region=${REGION}#RouteTables:"
    "vpc-igws|https://${REGION}.console.aws.amazon.com/vpcconsole/home?region=${REGION}#igws:"
    "vpc-security-groups|https://${REGION}.console.aws.amazon.com/vpcconsole/home?region=${REGION}#SecurityGroups:"
    "vpc-nacls|https://${REGION}.console.aws.amazon.com/vpcconsole/home?region=${REGION}#acls:"
    "ec2-dashboard|https://${REGION}.console.aws.amazon.com/ec2/home?region=${REGION}#Home:"
    "ec2-launch-wizard|https://${REGION}.console.aws.amazon.com/ec2/home?region=${REGION}#LaunchInstances:"
    "ec2-volumes|https://${REGION}.console.aws.amazon.com/ec2/home?region=${REGION}#Volumes:"
    "ec2-key-pairs|https://${REGION}.console.aws.amazon.com/ec2/home?region=${REGION}#KeyPairs:"
    "kms-create-key|https://${REGION}.console.aws.amazon.com/kms/home?region=${REGION}#/kms/keys/create"
    "cloudtrail-trails|https://${REGION}.console.aws.amazon.com/cloudtrailv2/home?region=${REGION}#/trails"
  )
fi

if has_mode "--wave2" || has_mode "--wave2-only"; then
  PAGES+=(
    "lambda|https://${REGION}.console.aws.amazon.com/lambda/home?region=${REGION}#/functions"
    "dynamodb|https://${REGION}.console.aws.amazon.com/dynamodbv2/home?region=${REGION}#tables"
    "apigateway|https://${REGION}.console.aws.amazon.com/apigateway/main/apis?region=${REGION}"
    "sqs|https://${REGION}.console.aws.amazon.com/sqs/v3/home?region=${REGION}#/queues"
    "sns|https://${REGION}.console.aws.amazon.com/sns/v3/home?region=${REGION}#/topics"
    "eventbridge|https://${REGION}.console.aws.amazon.com/events/home?region=${REGION}#/rules"
    "cloudwatch|https://${REGION}.console.aws.amazon.com/cloudwatch/home?region=${REGION}#"
  )
fi

if has_mode "--wave2-deep"; then
  PAGES+=(
    "lambda-create|https://${REGION}.console.aws.amazon.com/lambda/home?region=${REGION}#/create/function"
    "lambda-layers|https://${REGION}.console.aws.amazon.com/lambda/home?region=${REGION}#/layers"
    "dynamodb-create|https://${REGION}.console.aws.amazon.com/dynamodbv2/home?region=${REGION}#create-table"
    "dynamodb-explore|https://${REGION}.console.aws.amazon.com/dynamodbv2/home?region=${REGION}#item-explorer"
    "apigateway-create|https://${REGION}.console.aws.amazon.com/apigateway/main/api-detail?region=${REGION}"
    "sqs-create|https://${REGION}.console.aws.amazon.com/sqs/v3/home?region=${REGION}#/create-queue"
    "sns-create-topic|https://${REGION}.console.aws.amazon.com/sns/v3/home?region=${REGION}#/create-topic"
    "sns-subscriptions|https://${REGION}.console.aws.amazon.com/sns/v3/home?region=${REGION}#/subscriptions"
    "eventbridge-buses|https://${REGION}.console.aws.amazon.com/events/home?region=${REGION}#/eventbuses"
    "eventbridge-create-rule|https://${REGION}.console.aws.amazon.com/events/home?region=${REGION}#/eventbus/default/rules/create"
  )
fi

if has_mode "--wave3"; then
  PAGES+=(
    "cw-overview|https://${REGION}.console.aws.amazon.com/cloudwatch/home?region=${REGION}#home:"
    "cw-log-groups|https://${REGION}.console.aws.amazon.com/cloudwatch/home?region=${REGION}#logsV2:log-groups"
    "cw-alarms|https://${REGION}.console.aws.amazon.com/cloudwatch/home?region=${REGION}#alarmsV2:"
    "cw-metrics|https://${REGION}.console.aws.amazon.com/cloudwatch/home?region=${REGION}#metricsV2:"
    "secrets-list|https://${REGION}.console.aws.amazon.com/secretsmanager/listsecrets?region=${REGION}"
    "secrets-create|https://${REGION}.console.aws.amazon.com/secretsmanager/newsecret?region=${REGION}"
    "ssm-parameters|https://${REGION}.console.aws.amazon.com/systems-manager/parameters/?region=${REGION}"
    "ssm-create-param|https://${REGION}.console.aws.amazon.com/systems-manager/parameters/create?region=${REGION}"
    "cfn-stacks|https://${REGION}.console.aws.amazon.com/cloudformation/home?region=${REGION}#/stacks"
    "cfn-create-stack|https://${REGION}.console.aws.amazon.com/cloudformation/home?region=${REGION}#/stacks/create/template"
  )
fi

if has_mode "--wave4"; then
  PAGES+=(
    "route53-zones|https://us-east-1.console.aws.amazon.com/route53/v2/hostedzones#"
    "rds-databases|https://${REGION}.console.aws.amazon.com/rds/home?region=${REGION}#databases:"
    "ecr-repos|https://${REGION}.console.aws.amazon.com/ecr/repositories?region=${REGION}"
    "ecs-clusters|https://${REGION}.console.aws.amazon.com/ecs/v2/clusters?region=${REGION}"
    "cognito-pools|https://${REGION}.console.aws.amazon.com/cognito/v2/idp/user-pools?region=${REGION}"
  )
fi

if has_mode "--wave4-deep"; then
  PAGES+=(
    "route53-create-zone|https://us-east-1.console.aws.amazon.com/route53/v2/hostedzones#CreateHostedZone"
    "rds-create-db|https://${REGION}.console.aws.amazon.com/rds/home?region=${REGION}#launch-dbinstance:"
    "rds-snapshots|https://${REGION}.console.aws.amazon.com/rds/home?region=${REGION}#snapshots-list:"
    "ecr-create-repo|https://${REGION}.console.aws.amazon.com/ecr/repositories/create?region=${REGION}"
    "ecs-task-defs|https://${REGION}.console.aws.amazon.com/ecs/v2/task-definitions?region=${REGION}"
    "ecs-create-cluster|https://${REGION}.console.aws.amazon.com/ecs/v2/clusters/create?region=${REGION}"
    "cognito-create-pool|https://${REGION}.console.aws.amazon.com/cognito/v2/idp/user-pools/create?region=${REGION}"
  )
fi

mkdir -p "$OUT_DIR"

echo "Will open ${#PAGES[@]} AWS Console pages in your default browser (region: $REGION)"
echo "Modes: ${MODES[*]} | Wait per page: ${WAIT}s | Output folder: $OUT_DIR"
echo "Make sure your browser window is visible and focused on your screen."
echo "Note: Review and crop/blur any account ID, email, or sensitive names before sharing."
read -r -p "Continue? [y/N]: " ans
[[ "${ans,,}" == "y" || "${ans,,}" == "yes" ]] || { echo "Cancelled."; exit 0; }

capture_window() {
  local target="$1"
  if command -v gnome-screenshot >/dev/null 2>&1; then
    gnome-screenshot -w -f "$target"
  elif command -v xfce4-screenshooter >/dev/null 2>&1; then
    xfce4-screenshooter -w -s "$target"
  elif command -v import >/dev/null 2>&1; then
    import -window root "$target"
  else
    echo "No supported screenshot tool found (gnome-screenshot / xfce4-screenshooter / import)." >&2
    exit 1
  fi
}

for entry in "${PAGES[@]}"; do
  name="${entry%%|*}"
  url="${entry#*|}"
  out_file="$OUT_DIR/${name}.png"
  echo "[→] Opening $name: $url"
  xdg-open "$url" >/dev/null 2>&1 &
  sleep "$WAIT"
  capture_window "$out_file"
  echo "[✓] Saved $out_file"
done

echo
echo "Done! Captured ${#PAGES[@]} screenshots in $OUT_DIR."
echo "Remember to review/crop sensitive details before asking me to inspect them."
