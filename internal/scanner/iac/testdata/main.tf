resource "aws_s3_bucket" "logs" {
  bucket = "logs"
  acl    = "public-read"
}

resource "aws_s3_bucket" "ok" {
  acl = "private"
}

resource "aws_s3_bucket_public_access_block" "pab" {
  bucket              = aws_s3_bucket.logs.id
  block_public_acls   = false
  block_public_policy = true
}

resource "aws_security_group" "web" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["::/0"]
  }
}

resource "aws_security_group_rule" "rdp" {
  type        = "ingress"
  from_port   = 3389
  to_port     = 3389
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}

resource "aws_ebs_volume" "data" {
  size = 10
}

resource "aws_db_instance" "db" {
  storage_encrypted   = true
  publicly_accessible = true
}

resource "aws_instance" "box" {
  ami = "ami-123"
}

resource "aws_instance" "good" {
  metadata_options {
    http_tokens = "required"
  }
}

resource "aws_iam_policy" "admin" {
  policy = <<JSON
{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}
JSON
}

resource "google_storage_bucket_iam_member" "pub" {
  member = "allUsers"
}

resource "azurerm_storage_account" "sa" {
  min_tls_version = "TLS1_0"
}

# cerberus-ignore: iac.tf.ebs-unencrypted
resource "aws_ebs_volume" "scratch" {
  size = 1
}
