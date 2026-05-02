import os
import boto3
from botocore.config import Config
from dotenv import load_dotenv

load_dotenv()

B2_ENDPOINT = os.environ.get("B2_ENDPOINT")
B2_KEY_ID = os.environ.get("B2_KEY_ID")
B2_APPLICATION_KEY = os.environ.get("B2_APPLICATION_KEY")
B2_BUCKET_NAME = os.environ.get("B2_BUCKET_NAME")

s3_client = boto3.client(
    service_name='s3',
    endpoint_url=B2_ENDPOINT,
    aws_access_key_id=B2_KEY_ID,
    aws_secret_access_key=B2_APPLICATION_KEY,
    config=Config(signature_version='s3v4')
)

try:
    response = s3_client.list_objects_v2(Bucket=B2_BUCKET_NAME, MaxKeys=1)
    if 'Contents' in response:
        key = response['Contents'][0]['Key']
        print(f"Found key: {key}")
        try:
            head_resp = s3_client.head_object(Bucket=B2_BUCKET_NAME, Key=key)
            print("Head object succeeded!")
        except Exception as e:
            print(f"Head object failed: {type(e).__name__} - {e}")
except Exception as e:
    print(f"List failed: {e}")
