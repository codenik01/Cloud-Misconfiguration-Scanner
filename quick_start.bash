# Install Go dependencies
go mod init cloud-scanner
go mod tidy

# Build
go build -o cloud-scanner .

# Configure AWS credentials
aws configure

# Basic scan (all services)
./cloud-scanner

# Specific profile/region
./cloud-scanner -p myprod -r us-west-2

# Specific services
./cloud-scanner -s s3 -s ec2

# Interactive mode (add this enhancement if needed)
