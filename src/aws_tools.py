import os
import boto3
from moto import mock_aws

# Toggle between safe local mock AWS and real AWS account
MOCK_MODE = os.getenv("MOCK_MODE", "true").lower() == "true"

def _seed_mock_environment(s3, iam, ec2):
    """Creates realistic misconfigured AWS resources for local testing."""
    # 1. Misconfigured Public S3 Bucket
    s3.create_bucket(
        Bucket="prod-customer-backups-2026",
        CreateBucketConfiguration={"LocationConstraint": "ap-south-1"}
    )
    s3.put_public_access_block(
        Bucket="prod-customer-backups-2026",
        PublicAccessBlockConfiguration={"BlockPublicAcls": False}
    )

    # 2. IAM User with Login Profile (Console Access) but NO MFA
    iam.create_user(UserName="rahul.devops")
    iam.create_login_profile(UserName="rahul.devops", Password="TempPassword@123")

    # 3. Security Group with SSH (Port 22) open to 0.0.0.0/0
    sg = ec2.create_security_group(
        GroupName="prod-web-sg",
        Description="Production web server security group"
    )
    ec2.authorize_security_group_ingress(
        GroupId=sg["GroupId"],
        IpPermissions=[{
            "IpProtocol": "tcp",
            "FromPort": 22,
            "ToPort": 22,
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}]
        }]
    )

def run_full_cspm_scan(region: str = "ap-south-1") -> list[dict]:
    """Scans S3, IAM, and EC2 Security Groups and returns CIS Benchmark findings."""
    findings = []

    def _execute_scan():
        s3 = boto3.client("s3", region_name=region)
        iam = boto3.client("iam", region_name=region)
        ec2 = boto3.client("ec2", region_name=region)

        if MOCK_MODE:
            _seed_mock_environment(s3, iam, ec2)

        # --- CHECK 1: S3 Public Access (CIS AWS 2.1.5) ---
        for bucket in s3.list_buckets().get("Buckets", []):
            b_name = bucket["Name"]
            try:
                pab = s3.get_public_access_block(Bucket=b_name)["PublicAccessBlockConfiguration"]
                is_secure = all([
                    pab.get("BlockPublicAcls", False),
                    pab.get("BlockPublicPolicy", False),
                    pab.get("IgnorePublicAcls", False),
                    pab.get("RestrictPublicBuckets", False)
                ])
            except Exception:
                is_secure = False

            if not is_secure:
                findings.append({
                    "rule_id": "CIS-AWS-2.1.5",
                    "severity": "CRITICAL",
                    "service": "S3",
                    "resource_id": b_name,
                    "issue": "S3 bucket does not have all Block Public Access settings enabled.",
                    "remediation_action": "enable_s3_public_block"
                })

        # --- CHECK 2: IAM Console Users Without MFA (CIS AWS 1.10) ---
        for user in iam.list_users().get("Users", []):
            u_name = user["UserName"]
            has_console_access = False
            try:
                iam.get_login_profile(UserName=u_name)
                has_console_access = True
            except Exception:
                has_console_access = False

            if has_console_access:
                mfa_devices = iam.list_mfa_devices(UserName=u_name).get("MFADevices", [])
                if len(mfa_devices) == 0:
                    findings.append({
                        "rule_id": "CIS-AWS-1.10",
                        "severity": "HIGH",
                        "service": "IAM",
                        "resource_id": u_name,
                        "issue": f"IAM user '{u_name}' has AWS Console password enabled without MFA.",
                        "remediation_action": "enforce_iam_mfa_policy"
                    })

        # --- CHECK 3: Open SSH Port 22 in Security Groups (CIS AWS 5.2) ---
        for sg in ec2.describe_security_groups().get("SecurityGroups", []):
            sg_id = sg["GroupId"]
            sg_name = sg["GroupName"]
            for perm in sg.get("IpPermissions", []):
                from_port = perm.get("FromPort")
                to_port = perm.get("ToPort")
                if from_port is not None and from_port <= 22 <= to_port:
                    for ip_range in perm.get("IpRanges", []):
                        if ip_range.get("CidrIp") == "0.0.0.0/0":
                            findings.append({
                                "rule_id": "CIS-AWS-5.2",
                                "severity": "CRITICAL",
                                "service": "EC2-SG",
                                "resource_id": f"{sg_id} ({sg_name})",
                                "issue": "Security Group allows unrestricted SSH (Port 22) from 0.0.0.0/0.",
                                "remediation_action": "revoke_public_ssh"
                            })

    if MOCK_MODE:
        with mock_aws():
            _execute_scan()
    else:
        _execute_scan()

    return findings


def remediate_s3_public_access(bucket_name: str, approved: bool = False, region: str = "ap-south-1") -> dict:
    """Enables Block Public Access on an S3 bucket ONLY if human-approved."""
    if not approved:
        return {
            "status": "BLOCKED",
            "message": f"Guardrail triggered: Human approval required before modifying bucket '{bucket_name}'."
        }

    def _apply_fix():
        s3 = boto3.client("s3", region_name=region)
        if MOCK_MODE:
            s3.create_bucket(
                Bucket=bucket_name,
                CreateBucketConfiguration={"LocationConstraint": region}
            )
        s3.put_public_access_block(
            Bucket=bucket_name,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True
            }
        )

    if MOCK_MODE:
        with mock_aws():
            _apply_fix()
    else:
        _apply_fix()

    return {
        "status": "REMEDIATED",
        "message": f"Successfully enabled all 4 Block Public Access settings on '{bucket_name}'."
    }


# Quick test when running this file directly
if __name__ == "__main__":
    results = run_full_cspm_scan()
    print(f"Total Security Violations Found: {len(results)}\n")
    for item in results:
        print(f"[{item['severity']}] {item['rule_id']} | {item['resource_id']} -> {item['issue']}")
