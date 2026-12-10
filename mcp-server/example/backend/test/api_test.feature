Feature: Contratos BDD 11X para API Multi-Tenant de Telemetría

  Background:
    * def envBaseUrl = java.lang.System.getenv('API_BASE_URL')
    * url karate.properties['baseUrl'] || karate.properties['API_BASE_URL'] || envBaseUrl || 'http://qa-backend:8000'

  Scenario: Registro idempotente y consulta inmediata sin mocks intermedios (Anti-Silo)
    Given path '/api/v1/devices'
    And header X-Tenant-Id = 'tenant-demo'
    And header X-Auth-Tenant = 'tenant-demo'
    And header Idempotency-Key = java.util.UUID.randomUUID() + ''
    And request { id: 'dev-bdd-01', hostname: 'core-edge-01', cpu_load_pct: 37.5 }
    When method post
    Then status 201
    And match response.hostname == 'core-edge-01'
    And match response.cpu_load_pct == '37.5'
    And match response.audit_actor == 'operador.noc'

    Given path '/api/v1/devices'
    And param refresh = true
    And header X-Tenant-Id = 'tenant-demo'
    And header X-Auth-Tenant = 'tenant-demo'
    When method get
    Then status 200
    And match header Cache-Control == 'no-store'
    And match response[*].id contains 'dev-bdd-01'

    Given path '/health'
    When method get
    Then status 200
    And match response.status == 'ok'
    And match header Strict-Transport-Security contains 'max-age='
    And match header Content-Security-Policy contains "frame-ancestors 'none'"
    And match header X-Content-Type-Options == 'nosniff'
    And match header X-Frame-Options == 'DENY'
    And match header Referrer-Policy == 'strict-origin-when-cross-origin'
    And match header Permissions-Policy contains 'geolocation=()'
    And match header Cross-Origin-Resource-Policy == 'same-origin'
