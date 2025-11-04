Param(
    [string]$ScanPath='.'
)
Write-Host 'Setting up environment...'
python -m pip install --upgrade pip | Out-Null
python -m pip install -r requirements.txt | Out-Null
Write-Host 'Running secret scanner...'
python secret_scanner.py --scan $ScanPath --report output.json
Write-Host 'Running tests...'
pytest -q
Write-Host 'Report generated at output.json'
