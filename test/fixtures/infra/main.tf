provider "aws" {
  region     = "us-east-1"
  access_key = "AKIAIOSFODNN7EXAMPLE"
  secret_key = "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY"
}

resource "aws_security_group" "admin" {
  name = "admin"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_s3_bucket" "assets" {
  bucket = "fixture-assets"
  acl    = "public-read"
}

resource "aws_db_instance" "db" {
  publicly_accessible = true
  storage_encrypted   = false
}

resource "aws_iam_policy" "god" {
  policy = jsonencode({
    Statement = [{
      "Action" : "*",
      "Effect" : "Allow",
      "Resource" : "*"
    }]
  })
}
