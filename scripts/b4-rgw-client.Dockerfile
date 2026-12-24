# Local SDK probe based on the existing API image. The production Dockerfile pins the same SDK.
FROM trace-api:latest
RUN pip install --no-cache-dir boto3==1.37.38
