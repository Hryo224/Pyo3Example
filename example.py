import os
import argparse
import nvd_cve_fetcher

def main():
    """
    This script fetches data for a given CVE from the NVD and stores it in a PostgreSQL database
    using a Rust-based module.

    Database connection details must be provided via environment variables:
    - DB_USER: The username for the database.
    - DB_PASSWORD: The password for the database.
    - DB_HOST: The database host (e.g., 'localhost').
    - DB_PORT: The database port (e.g., '5432').
    - DB_NAME: The name of the database.
    """
    parser = argparse.ArgumentParser(description="Fetch CVE data and store it in PostgreSQL.")
    parser.add_argument("cve_id", help="The CVE ID to fetch (e.g., 'CVE-2024-3094').")
    args = parser.parse_args()

    db_user = os.getenv("DB_USER", "myuser")
    db_password = os.getenv("DB_PASSWORD", "mypassword")
    db_host = os.getenv("DB_HOST", "localhost")
    db_port = os.getenv("DB_PORT", "5432")
    db_name = os.getenv("DB_NAME", "data")

    db_conn_str = f"postgresql://{db_user}:{db_password}@{db_host}:{db_port}/{db_name}"

    print(f"Fetching data for {args.cve_id}...")

    try:
        print(args.cve_id)
        nvd_cve_fetcher.fetch_and_store_cve(args.cve_id, db_conn_str)
        print("Successfully fetched and stored CVE data.")
    except Exception as e:
        print(f"An error occurred: {e}")

if __name__ == "__main__":
    main()

