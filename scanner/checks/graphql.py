"""GraphQL Introspection Check - detect exposed GraphQL introspection endpoints."""

import requests
import json
from scanner.models import Finding, create_session

# Common GraphQL endpoint paths
GRAPHQL_PATHS = [
    '/graphql',
    '/graphql/v1',
    '/gql',
    '/api/graphql',
    '/v1/graphql',
    '/v2/graphql',
    '/query',
    '/api/query',
]

# Introspection query payload
INTROSPECTION_QUERY = """
{
  __schema {
    types {
      name
      fields {
        name
        type {
          name
          kind
          ofType {
            name
            kind
          }
        }
      }
    }
  }
}
"""


def run(url, session, verbose=False):
    """Test for exposed GraphQL introspection endpoints."""
    findings = []
    from urllib.parse import urlparse, urljoin

    parsed = urlparse(url)
    base_url = f"{parsed.scheme}://{parsed.netloc}"

    for path in GRAPHQL_PATHS:
        test_url = urljoin(base_url, path.lstrip('/'))
        try:
            # Try GET request with query param
            r = session.get(test_url, params={'query': INTROSPECTION_QUERY},
                            timeout=15, headers={'Accept': 'application/json'})

            if r.status_code == 200 and r.headers.get('Content-Type', '').startswith('application/json'):
                try:
                    data = r.json()
                    if 'data' in data and '__schema' in data.get('data', {}):
                        schema = data['data']['__schema']
                        type_count = len(schema.get('types', []))
                        findings.append(Finding(
                            'HIGH',
                            f'GraphQL Introspection Enabled at {path}',
                            f'GraphQL introspection is enabled, exposing the entire schema '
                            f'({type_count} types). Attackers can discover all queries, mutations, '
                            f'and data models.',
                            f'URL: {test_url}\nTypes exposed: {type_count}',
                            'Disable introspection in production. Use a whitelist or authentication.'
                        ))
                        return findings
                except (json.JSONDecodeError, ValueError):
                    pass

            # Try POST request
            r2 = session.post(test_url,
                              json={'query': INTROSPECTION_QUERY},
                              timeout=15,
                              headers={'Content-Type': 'application/json'})

            if r2.status_code == 200 and r2.headers.get('Content-Type', '').startswith('application/json'):
                try:
                    data = r2.json()
                    if 'data' in data and '__schema' in data.get('data', {}):
                        schema = data['data']['__schema']
                        type_count = len(schema.get('types', []))
                        findings.append(Finding(
                            'HIGH',
                            f'GraphQL Introspection Enabled at {path} (POST)',
                            f'GraphQL introspection is enabled via POST, exposing the entire schema '
                            f'({type_count} types).',
                            f'URL: {test_url}\nTypes exposed: {type_count}',
                            'Disable introspection in production. Use a whitelist or authentication.'
                        ))
                        return findings
                except (json.JSONDecodeError, ValueError):
                    pass

        except requests.RequestException:
            continue

    return findings


def check_graphql(url, timeout=15):
    """Wrapper for vulnscanner.py entry point."""
    session = create_session()
    return run(url, session, verbose=False)
