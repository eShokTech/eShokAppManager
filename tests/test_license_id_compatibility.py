from __future__ import annotations

from eshok_app_manager.database import database
from tests.test_licensing import create_product, issue_license, licensing_client


def test_license_list_and_details_keep_ids_for_existing_licenses(licensing_client):
    client, headers, _key_store, _settings = licensing_client
    create_product(client, headers)

    older_license = issue_license(client, headers)
    newer_license = issue_license(client, headers)

    listed = client.get("/api/v1/licenses", headers=headers)
    assert listed.status_code == 200
    listed_by_id = {item["id"]: item for item in listed.json()}

    assert older_license["id"] in listed_by_id
    assert newer_license["id"] in listed_by_id
    assert listed_by_id[older_license["id"]]["subject"] == older_license["subject"]
    assert listed_by_id[newer_license["id"]]["subject"] == newer_license["subject"]

    older_details = client.get(
        f"/api/v1/licenses/{older_license['id']}",
        headers=headers,
    )
    assert older_details.status_code == 200
    assert older_details.json()["id"] == older_license["id"]
