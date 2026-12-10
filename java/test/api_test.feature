# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

Feature: Validación BDD de Caja Negra de la API REST Java 21/25 Spring Boot (Standard 11X)

  Background:
    * def envBaseUrl = java.lang.System.getenv('API_BASE_URL')
    * url karate.properties['api.base.url'] || karate.properties['API_BASE_URL'] || envBaseUrl || 'http://api:8080'
    * configure headers = { 'Content-Type': 'application/json', 'X-Tenant-ID': 'tenant-alpha' }
    * def newIdempotencyKey = function(){ return java.util.UUID.randomUUID() + '' }

  Scenario: 1. Healthcheck Actuator activo y cabeceras OSHP obligatorias
    Given path '/actuator/health'
    When method get
    Then status 200
    And match response.status == '#regex (?i)^(up|ok|healthy)$'
    And match header X-Content-Type-Options == 'nosniff'

  Scenario: 2. Métricas del sistema expuestas en formato Prometheus
    Given path '/actuator/prometheus'
    When method get
    Then status 200
    And match response contains 'http_'

  Scenario: 3. Acceso sin credenciales a ruta protegida devuelve 401
    Given path '/api/v1/users/me'
    When method get
    Then status 401

  Scenario: 4. Petición mutante sin Idempotency-Key devuelve 400
    Given path '/api/v1/items'
    And request { title: 'Sin Idempotency Key', quantity: 1 }
    When method post
    Then status 400

  Scenario: 5. Reutilización de Idempotency-Key con payload distinto devuelve 409 RFC 7807
    * def idemKey = newIdempotencyKey()
    Given path '/api/v1/items'
    And header Idempotency-Key = idemKey
    And request { title: 'Router Core A', quantity: 1 }
    When method post
    Then status 201

    Given path '/api/v1/items'
    And header Idempotency-Key = idemKey
    And request { title: 'Router Core B', quantity: 2 }
    When method post
    Then status 409
    And match response.title == '#string'

  Scenario: 6. Consulta de recurso inexistente devuelve 404
    Given path '/api/v1/items/00000000-0000-0000-0000-000000000000'
    When method get
    Then status 404

  Scenario: 7. Propagación Read-After-Write Anti-Silo, aislamiento X-Tenant-ID y bitácora Anti-UUID
    Given path '/api/v1/items'
    And header Idempotency-Key = newIdempotencyKey()
    And request { title: 'Router Core 11X', quantity: 1 }
    When method post
    Then status 201
    * def createdItemId = response.id

    Given path '/api/v1/items', createdItemId
    When method get
    Then status 200
    And match response.title == 'Router Core 11X'
    And match response.actor_username == '#string'
    And match response.actor_username != '#regex (?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'

    Given path '/api/v1/items', createdItemId
    And header X-Tenant-ID = 'tenant-omega'
    When method get
    Then status 404
