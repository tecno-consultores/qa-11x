# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

Feature: Validación BDD de la API Node.js (Standard 11X)

  Background:
    # URL apuntando al servicio Node.js en la red interna de Docker
    * def envBaseUrl = java.lang.System.getenv('API_BASE_URL')
    * def baseUrl = karate.properties['API_BASE_URL'] || envBaseUrl || 'http://api:3000'
    * url baseUrl
    * configure headers = { 'Content-Type': 'application/json', 'X-Tenant-ID': 'tenant-alpha' }
    * def newIdempotencyKey = function(){ return java.util.UUID.randomUUID() + '' }

  Scenario: 1. Verificar que la API responda al healthcheck con cabeceras OSHP y sin X-Powered-By
    Given path '/health'
    When method get
    Then status 200
    And match response.status == '#regex (?i)^(ok|healthy)$'
    And match responseHeaders['X-Content-Type-Options'][0] == 'nosniff'
    And match responseHeaders['X-Frame-Options'][0] == 'DENY'
    And assert !responseHeaders['X-Powered-By']

  Scenario: 2. Métricas del sistema expuestas en formato Prometheus
    Given path '/metrics'
    When method get
    Then status 200
    And match response contains 'http_'

  Scenario: 3. Acceso a ruta protegida sin credenciales devuelve 401
    Given path '/api/v1/users/me'
    When method get
    Then status 401

  Scenario: 4. Intento de acceso a ruta no encontrada devuelve 404
    Given path '/ruta-inexistente'
    When method get
    Then status 404

  Scenario: 5. Mutación sin cabecera Idempotency-Key es rechazada con 400
    Given path '/api/v1/items'
    And request { name: 'Nodo Core 11X', status: 'ACTIVE' }
    When method post
    Then status 400

  Scenario: 6. Reutilización de Idempotency-Key con payload distinto devuelve 409 RFC 7807
    * def conflictKey = newIdempotencyKey()
    Given path '/api/v1/items'
    And header Idempotency-Key = conflictKey
    And request { name: 'Nodo Core A', status: 'ACTIVE' }
    When method post
    Then status 201

    Given path '/api/v1/items'
    And header Idempotency-Key = conflictKey
    And request { name: 'Nodo Core B', status: 'PAUSED' }
    When method post
    Then status 409
    And match responseHeaders['Content-Type'][0] contains 'application/problem+json'
    And match response.title == '#string'

  Scenario: 7. Propagación transversal Read-After-Write, aislamiento X-Tenant-ID y cero UUID crudo
    Given path '/api/v1/items'
    And header Idempotency-Key = newIdempotencyKey()
    And request { name: 'Nodo Core 11X', status: 'ACTIVE' }
    When method post
    Then status 201
    * def createdId = response.id

    Given path '/api/v1/items', createdId
    When method get
    Then status 200
    And match response.name == 'Nodo Core 11X'
    And match response.actor_username == '#string'
    And match response.actor_username != '#regex (?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'

    Given path '/api/v1/items', createdId
    And header X-Tenant-ID = 'tenant-omega'
    When method get
    Then status 404
