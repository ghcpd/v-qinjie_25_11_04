#!/bin/bash

# Cybersecurity Secrets Detection - Environment Setup Script
# This script sets up the environment for running the secrets detection tool

set -e  # Exit on any error

echo "🔧 Setting up Cybersecurity Secrets Detection Environment..."

# Check if Python is installed
if ! command -v python3 &> /dev/null; then
    echo "❌ Python 3 is not installed. Please install Python 3.7+ and try again."
    exit 1
fi

# Check Python version
python_version=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
echo "✅ Python $python_version detected"

# Create virtual environment if it doesn't exist
if [ ! -d "venv" ]; then
    echo "📦 Creating virtual environment..."
    python3 -m venv venv
fi

# Activate virtual environment
echo "🔄 Activating virtual environment..."
source venv/bin/activate

# Upgrade pip
echo "⬆️  Upgrading pip..."
pip install --upgrade pip

# Install requirements
echo "📥 Installing dependencies..."
pip install -r requirements.txt

# Create necessary directories
echo "📁 Creating output directories..."
mkdir -p redacted
mkdir -p reports
mkdir -p test_results

# Make scripts executable
echo "🔐 Setting script permissions..."
chmod +x run_test.sh

echo "✅ Environment setup complete!"
echo ""
echo "To activate the environment manually, run:"
echo "  source venv/bin/activate"
echo ""
echo "To run the secrets detector, use:"
echo "  python secrets_detector.py --scan-path . --redact --report reports/security_report.json"
echo ""
echo "To run the automated tests, use:"
echo "  ./run_test.sh"