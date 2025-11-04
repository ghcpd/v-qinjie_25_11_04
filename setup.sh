#!/bin/bash

# Cybersecurity Secrets Scanner Setup Script
# This script sets up the environment for the secrets scanner

set -e

echo "🔒 Setting up Cybersecurity Secrets Scanner Environment"
echo "=================================================="

# Check if Python 3 is installed
if ! command -v python3 &> /dev/null; then
    echo "❌ Python 3 is required but not installed. Please install Python 3.8+ and try again."
    exit 1
fi

# Check Python version
python_version=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
echo "✅ Found Python $python_version"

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

# Make scripts executable
chmod +x run_test.sh 2>/dev/null || true

echo ""
echo "✅ Setup completed successfully!"
echo ""
echo "🚀 To get started:"
echo "   1. Activate the virtual environment: source venv/bin/activate"
echo "   2. Run the scanner: python main.py --scan ."
echo "   3. Or run tests: ./run_test.sh"
echo ""
echo "📋 Available commands:"
echo "   python main.py --scan <directory>     # Scan for secrets"
echo "   python main.py --remediate           # Fix detected secrets"
echo "   python main.py --report              # Generate security report"
echo ""