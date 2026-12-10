# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

Feature: Validación BDD semilla para servicios Python (pytest-bdd / Gherkin)

  Scenario: Normalización determinista de importes decimales sin precisión binaria
    Given un servicio Python configurado bajo Estándar 11X
    When se procesa un importe decimal exacto "149.95"
    Then la representación serializada mantiene exactamente dos decimales "149.95"
