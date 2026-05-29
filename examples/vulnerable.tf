resource "aws_s3_bucket" "public" {
  bucket = "demo-public-bucket"
  acl    = "public-read"
}

resource "aws_security_group" "wide_open" {
  name = "wide-open"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "exposed" {
  identifier            = "demo"
  publicly_accessible   = true
  storage_encrypted     = false
  username              = "admin"
  password              = "Hunter2!Hunter2!"
}

resource "aws_ebs_volume" "unenc" {
  availability_zone = "us-east-1a"
  size              = 8
  encrypted         = false
}

resource "aws_iam_policy" "too_broad" {
  policy = jsonencode({
    Version = "2012-10-17",
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}
