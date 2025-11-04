import os

# Secrets now externalized via environment variables after redaction.
API_KEY = os.getenv('API_KEY', '<REDACTED>')
DB_PASSWORD = os.getenv('DB_PASSWORD', '<REDACTED>')

def main():
    # Simulate using the secrets (DO NOT DO THIS IN REAL APPS)
    print('Server started...')
    # Pretend to use variables so linters don't complain
    if os.getenv('RUN_MODE') == 'debug':
        print(API_KEY[:5] + '...')
        print(DB_PASSWORD and 'DB_PASSWORD set')

if __name__ == '__main__':
    main()