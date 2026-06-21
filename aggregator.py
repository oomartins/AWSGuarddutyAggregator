"""
GuardDuty Aggregator Lambda (v2)
---------------------------------
Storage change: instead of one S3 file per finding (2,058 files),
now writes one JSON file per region containing ALL findings for that region.

Result: API Lambda reads 11 files instead of 2,058 — well within
API Gateway's 29 second timeout.

S3 structure:
  findings/region=us-east-1/findings.json   ← all findings for us-east-1
  findings/region=eu-west-1/findings.json   ← all findings for eu-west-1
  ... etc

Environment variables:
  FINDINGS_BUCKET  - S3 bucket name
  AUDIT_ACCOUNT_ID - audit account ID
  ROLE_NAME        - IAM role name to assume (default: GuardDutyAggregatorRole)
"""

import boto3
import json
import logging
import os
from datetime import datetime, timezone

logger = logging.getLogger()
logger.setLevel(logging.INFO)

FINDINGS_BUCKET  = os.environ["FINDINGS_BUCKET"]
AUDIT_ACCOUNT_ID = os.environ["AUDIT_ACCOUNT_ID"]
ROLE_NAME        = os.environ.get("ROLE_NAME", "GuardDutyAggregatorRole")

FINDING_CRITERIA = {
    "Criterion": {
        "service.archived": {
            "Eq": ["false"]
        }
    }
}


def assume_role(account_id):
    sts = boto3.client("sts")
    role_arn = f"arn:aws:iam::{account_id}:role/{ROLE_NAME}"
    logger.info(f"Assuming role: {role_arn}")
    resp = sts.assume_role(
        RoleArn=role_arn,
        RoleSessionName="GuardDutyAggregator",
        ExternalId="guardduty-aggregator",
        DurationSeconds=900
    )
    c = resp["Credentials"]
    return {
        "aws_access_key_id":     c["AccessKeyId"],
        "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token":     c["SessionToken"],
    }


def get_enabled_regions(creds):
    ec2 = boto3.client("ec2", **creds)
    all_regions = [
        r["RegionName"]
        for r in ec2.describe_regions(
            Filters=[{"Name": "opt-in-status", "Values": ["opt-in-not-required", "opted-in"]}]
        )["Regions"]
    ]
    enabled = []
    for region in all_regions:
        try:
            gd = boto3.client("guardduty", region_name=region, **creds)
            if gd.list_detectors()["DetectorIds"]:
                enabled.append(region)
        except Exception as e:
            logger.debug(f"Skipping {region}: {e}")
    logger.info(f"GuardDuty enabled in {len(enabled)} regions: {enabled}")
    return enabled


def fetch_findings_for_region(gd_client, detector_id, region):
    finding_ids = []
    paginator = gd_client.get_paginator("list_findings")
    for page in paginator.paginate(
        DetectorId=detector_id,
        FindingCriteria=FINDING_CRITERIA,
        SortCriteria={"AttributeName": "updatedAt", "OrderBy": "DESC"},
    ):
        finding_ids.extend(page["FindingIds"])

    if not finding_ids:
        logger.info(f"  {region}: 0 findings")
        return []

    findings = []
    for i in range(0, len(finding_ids), 50):
        batch = finding_ids[i:i + 50]
        resp = gd_client.get_findings(DetectorId=detector_id, FindingIds=batch)
        findings.extend(resp["Findings"])

    logger.info(f"  {region}: {len(findings)} findings")
    return findings


def write_region_findings_to_s3(s3_client, region, findings):
    """
    Write ALL findings for a region as a single JSON file.
    Replaces the entire file on each run — always fresh data.
    Key: findings/region=<region>/findings.json
    """
    harvested_at = datetime.now(timezone.utc).isoformat()
    payload = {
        "region":       region,
        "harvested_at": harvested_at,
        "count":        len(findings),
        "findings":     findings
    }
    key = f"findings/region={region}/findings.json"
    s3_client.put_object(
        Bucket=FINDINGS_BUCKET,
        Key=key,
        Body=json.dumps(payload, default=str),
        ContentType="application/json",
    )
    logger.info(f"  Wrote {len(findings)} findings to s3://{FINDINGS_BUCKET}/{key}")


def lambda_handler(event, context):
    s3 = boto3.client("s3")

    try:
        creds = assume_role(AUDIT_ACCOUNT_ID)
    except Exception as e:
        logger.error(f"Failed to assume role: {e}")
        raise

    regions = get_enabled_regions(creds)
    total_findings = 0
    summary = []

    for region in regions:
        try:
            gd = boto3.client("guardduty", region_name=region, **creds)
            detectors = gd.list_detectors()["DetectorIds"]
            if not detectors:
                continue
            detector_id = detectors[0]

            findings = fetch_findings_for_region(gd, detector_id, region)
            write_region_findings_to_s3(s3, region, findings)

            total_findings += len(findings)
            summary.append({"region": region, "findings_written": len(findings)})

        except Exception as e:
            logger.error(f"Error processing region {region}: {e}")
            summary.append({"region": region, "error": str(e)})

    logger.info(f"Run complete. {total_findings} total findings across {len(regions)} regions.")
    return {"status": "ok", "total_findings": total_findings, "summary": summary}
