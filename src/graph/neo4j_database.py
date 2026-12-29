"""Mirror verified local records into a dedicated Neo4j graph."""

import os

from neo4j import GraphDatabase


SYNC = """
UNWIND $records AS record
MERGE (ssid:GuardianSSID {name: record.ssid})
MERGE (ap:GuardianAccessPoint {bssid: record.bssid})
SET ap.security = record.security
MERGE (ap)-[:ADVERTISES]->(ssid)
"""


def configured():
    return all(os.environ.get(name) for name in ("NEO4J_URI", "NEO4J_USER", "NEO4J_PASSWORD"))


def sync(records):
    if not configured():
        raise ValueError("Set NEO4J_URI, NEO4J_USER and NEO4J_PASSWORD before syncing")
    with GraphDatabase.driver(
        os.environ["NEO4J_URI"],
        auth=(os.environ["NEO4J_USER"], os.environ["NEO4J_PASSWORD"]),
        connection_timeout=5, connection_acquisition_timeout=8,
    ) as driver:
        with driver.session(database=os.environ.get("NEO4J_DATABASE", "neo4j")) as session:
            session.run("""CREATE CONSTRAINT guardian_ssid_name IF NOT EXISTS
                FOR (n:GuardianSSID) REQUIRE n.name IS UNIQUE""").consume()
            session.run("""CREATE CONSTRAINT guardian_access_point_bssid IF NOT EXISTS
                FOR (n:GuardianAccessPoint) REQUIRE n.bssid IS UNIQUE""").consume()

            def replace_graph(transaction):
                transaction.run("MATCH (n) WHERE n:GuardianSSID OR n:GuardianAccessPoint DETACH DELETE n").consume()
                transaction.run(SYNC, records=records).consume()
            session.execute_write(replace_graph)
