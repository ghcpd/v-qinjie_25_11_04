#!/bin/bash
# Secrets Detection and Assessment Tool Setup Script
# Sets up the complete assessment environment

set -e  # Exit on any error

echo "=== Secrets Detection and Assessment Tool Setup ==="
echo "Setting up cybersecurity assessment environment..."

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Function to print colored output
print_status() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Check if Python is installed
if ! command -v python3 &> /dev/null; then
    print_error "Python 3 is not installed. Please install Python 3.8 or higher."
    exit 1
fi

# Check Python version
PYTHON_VERSION=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
print_status "Python version: $PYTHON_VERSION"

if [[ $(echo "$PYTHON_VERSION >= 3.8" | bc -l) -eq 0 ]]; then
    print_error "Python 3.8 or higher is required. Current version: $PYTHON_VERSION"
    exit 1
fi

# Create virtual environment if it doesn't exist
if [ ! -d "venv" ]; then
    print_status "Creating virtual environment..."
    python3 -m venv venv
else
    print_status "Virtual environment already exists"
fi

# Activate virtual environment
print_status "Activating virtual environment..."
source venv/bin/activate

# Upgrade pip
print_status "Upgrading pip..."
pip install --upgrade pip

# Install requirements
print_status "Installing Python dependencies..."
pip install -r requirements.txt

# Create necessary directories
print_status "Creating output directories..."
mkdir -p reports
mkdir -p redacted_files
mkdir -p test_results
mkdir -p secure_examples

# Make scripts executable
print_status "Setting file permissions..."
chmod +x *.py
chmod +x *.sh 2>/dev/null || true

# Run initial tests to verify setup
print_status "Running setup verification tests..."
python3 -c "import yaml, re, json; print('Core modules imported successfully')"

# Create .gitignore if it doesn't exist
if [ ! -f ".gitignore" ]; then
    print_status "Creating .gitignore file..."
    cat > .gitignore << EOF
# Secrets and Environment Files
.env
.env.local
.env.*.local
*.key
*.pem
*.p12
*.pfx

# Virtual environment
venv/
__pycache__/
*.pyc
*.pyo

# Reports and outputs
reports/
test_results/
*.log

# IDE files
.vscode/
.idea/
*.swp
*.swo

# OS files
.DS_Store
Thumbs.db
EOF
fi

# Display setup summary
echo
print_status "Setup completed successfully!"
echo
echo "Environment Details:"
echo "  Python version: $PYTHON_VERSION"
echo "  Virtual environment: $(pwd)/venv"
echo "  Dependencies installed: $(pip list | wc -l) packages"
echo
echo "Quick Start:"
echo "  1. Run detection: python3 secrets_detector.py"
echo "  2. Run remediation: python3 remediation.py"
echo "  3. Run tests: python3 test_secrets.py"
echo "  4. Run full assessment: ./run_test.sh"
echo
echo "Next Steps:"
echo "  - Review the generated files in your project"
echo "  - Run './run_test.sh' for a complete assessment"
echo "  - Check the 'reports' directory for detailed findings"
echo
print_warning "Remember to activate the virtual environment before running tools:"
echo "  source venv/bin/activate"
echo
echo "=== Setup Complete ==="