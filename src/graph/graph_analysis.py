"""Graph construction and checks shared by the dashboard and detection engine."""

import networkx as nx


def trusted_graph(records):
    graph = nx.Graph()
    for record in records:
        network = ("SSID", record["ssid"])
        access_point = ("BSSID", record["bssid"])
        graph.add_edge(network, access_point, security=record["security"])
    return graph


def assess(graph, observation):
    network = ("SSID", observation.ssid)
    access_point = ("BSSID", observation.bssid)
    if graph.has_edge(network, access_point):
        expected = graph.edges[network, access_point]["security"]
        if expected != observation.security:
            return False, ["Security mode differs from the trusted record"]
        return True, []
    if access_point in graph:
        return False, ["Known access point advertises a different network name"]
    if network in graph and observation.ssid:
        return False, ["Unlisted access point advertises a trusted network name"]
    return False, []
