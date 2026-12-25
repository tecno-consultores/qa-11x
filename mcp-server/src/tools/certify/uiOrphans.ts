// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  hasUnitTestForUiComponent,
  isAstroLayoutFile,
  isMultiFrameworkUiComponent,
  isMultiFrameworkUiUnitFile,
} from '../certifyFrameworkParity.js';
import { hasNuxtConfigInDir, isNuxtLayoutVueFile } from '../certifyWebFrameworksParity.js';
import {
  buildCheckOutcome,
  collectFilesWithExtensions,
  FRONTEND_DIR,
  GATE_STATUS_FAILED,
  GATE_STATUS_PASSED,
  GATE_STATUS_SKIPPED,
  PACKAGE_JSON_FILE,
  REACT_FRONTEND_DIR,
  type GateCheckOutcome,
} from './shared.js';

export function collectCandidateUiComponents(candidateRoots: readonly string[]): string[] {
  const visited = new Set<string>();
  const components: string[] = [];
  for (const rootDir of candidateRoots) {
    if (!fs.existsSync(rootDir)) continue;
    for (const fullFile of collectFilesWithExtensions(rootDir, [
      '.vue',
      '.tsx',
      '.jsx',
      '.svelte',
      '.astro',
      '.component.ts',
    ])) {
      if (visited.has(fullFile)) continue;
      visited.add(fullFile);
      if (
        isMultiFrameworkUiComponent(path.basename(fullFile)) &&
        !isNuxtLayoutVueFile(fullFile) &&
        !isAstroLayoutFile(fullFile)
      ) {
        components.push(fullFile);
      }
    }
  }
  return components;
}

export function resolveUiCandidateRoots(projectPath: string): string[] {
  const roots = [
    path.join(projectPath, 'src', 'components'),
    path.join(projectPath, 'src', 'views'),
    path.join(projectPath, 'src', 'pages'),
    path.join(projectPath, 'src', 'routes'),
    path.join(projectPath, 'src', 'lib'),
    path.join(projectPath, 'src', 'app'),
    path.join(projectPath, FRONTEND_DIR, 'src'),
    path.join(projectPath, 'vue3', 'src'),
    path.join(projectPath, REACT_FRONTEND_DIR, 'src'),
  ];
  for (const sub of ['', FRONTEND_DIR, REACT_FRONTEND_DIR, 'vue3']) {
    const baseDir = sub ? path.join(projectPath, sub) : projectPath;
    if (fs.existsSync(path.join(baseDir, PACKAGE_JSON_FILE))) {
      roots.push(path.join(baseDir, 'app'));
    }
    if (hasNuxtConfigInDir(baseDir)) {
      roots.push(path.join(baseDir, 'pages'), path.join(baseDir, 'components'));
    }
  }
  return roots;
}

export function checkFlutterWidgetOrphans(projectPath: string): string[] | null {
  const pubspecPath = path.join(projectPath, 'pubspec.yaml');
  if (!fs.existsSync(pubspecPath)) return null;
  const pubspec = fs.readFileSync(pubspecPath, 'utf8');
  const isFlutter = pubspec
    .split(/\r?\n/)
    .some((ln) => /^\s*flutter\s*:/.test(ln) || /sdk\s*:\s*flutter/i.test(ln));
  if (!isFlutter) return null;
  const libDir = path.join(projectPath, 'lib');
  if (!fs.existsSync(libDir)) return null;
  const dartFiles = collectFilesWithExtensions(libDir, ['.dart']).filter(
    (f) => path.basename(f) !== 'main.dart' && !f.endsWith('.g.dart') && !f.endsWith('.freezed.dart')
  );
  const widgets = dartFiles.filter((f) =>
    /\bclass\s+[A-Z]\w*\s+extends\s+(?:StatelessWidget|StatefulWidget)\b/.test(
      fs.readFileSync(f, 'utf8')
    )
  );
  if (widgets.length === 0) return null;
  const testFiles = collectFilesWithExtensions(path.join(projectPath, 'test'), ['_test.dart']);
  const testText = testFiles.map((tf) => fs.readFileSync(tf, 'utf8')).join('\n');
  return widgets
    .filter((wf) => {
      const stem = path.basename(wf, '.dart');
      return (
        !testFiles.some((tf) => path.basename(tf) === `${stem}_test.dart`) &&
        !testText.includes(path.basename(wf))
      );
    })
    .map((wf) => `Widget Flutter huérfano sin prueba unitaria/widget: ${path.relative(projectPath, wf)}`);
}

const EXEMPT_RAZOR_UI_BASENAMES: ReadonlySet<string> = new Set([
  '_imports.razor',
  'app.razor',
  'routes.razor',
  'mainlayout.razor',
  'navmenu.razor',
  'error.razor',
  'redirecttologin.razor',
  '_host.cshtml',
  '_layout.cshtml',
  '_viewimports.cshtml',
  '_viewstart.cshtml',
]);

export function checkBlazorRazorOrphans(projectPath: string): string[] | null {
  let razorFiles: string[];
  try {
    razorFiles = collectFilesWithExtensions(projectPath, ['.razor']).filter(
      (f) => !EXEMPT_RAZOR_UI_BASENAMES.has(path.basename(f).toLowerCase())
    );
  } catch {
    return null;
  }
  if (razorFiles.length === 0) return null;
  const csTestFiles = collectFilesWithExtensions(projectPath, ['.cs']).filter((f) =>
    /Tests?\.cs$/i.test(path.basename(f))
  );
  const testText = csTestFiles.map((tf) => fs.readFileSync(tf, 'utf8')).join('\n');
  return razorFiles
    .filter((rf) => {
      const stem = path.basename(rf, '.razor');
      const hasNamedTest = csTestFiles.some((tf) => {
        const low = path.basename(tf).toLowerCase();
        return low === `${stem.toLowerCase()}test.cs` || low === `${stem.toLowerCase()}tests.cs`;
      });
      const hasBunitRef =
        testText.includes(`RenderComponent<${stem}>`) || testText.includes(`Render<${stem}>`);
      return !hasNamedTest && !hasBunitRef;
    })
    .map(
      (rf) => `Componente Blazor/Razor huérfano sin prueba unitaria bUnit: ${path.relative(projectPath, rf)}`
    );
}

export function checkOrphanUiComponents(projectPath: string): GateCheckOutcome {
  const candidateRoots = resolveUiCandidateRoots(projectPath);
  const testRoots = [
    ...candidateRoots,
    path.join(projectPath, 'tests'),
    path.join(projectPath, 'test'),
    path.join(projectPath, FRONTEND_DIR, 'tests'),
    path.join(projectPath, FRONTEND_DIR, 'test'),
    path.join(projectPath, 'vue3', 'tests'),
    path.join(projectPath, 'vue3', 'test'),
    path.join(projectPath, REACT_FRONTEND_DIR, 'tests'),
    path.join(projectPath, REACT_FRONTEND_DIR, 'test'),
  ];

  const components = collectCandidateUiComponents(candidateRoots);
  const flutterBlockers = checkFlutterWidgetOrphans(projectPath);
  const blazorBlockers = checkBlazorRazorOrphans(projectPath);
  if (components.length === 0 && flutterBlockers === null && blazorBlockers === null) {
    return buildCheckOutcome(GATE_STATUS_SKIPPED);
  }

  const allTestFiles = Array.from(
    new Set(
      testRoots
        .flatMap((r) =>
          collectFilesWithExtensions(r, ['.ts', '.tsx', '.js', '.jsx', '.vue', '.svelte', '.astro'])
        )
        .filter((f) => isMultiFrameworkUiUnitFile(path.basename(f)))
    )
  );
  const testContentsCache = new Map<string, string>();
  const blockers: string[] = [...(flutterBlockers ?? []), ...(blazorBlockers ?? [])];
  for (const compFile of components) {
    if (!hasUnitTestForUiComponent(compFile, allTestFiles, testContentsCache)) {
      blockers.push(`Componente UI huérfano sin prueba unitaria: ${path.relative(projectPath, compFile)}`);
    }
  }

  return buildCheckOutcome(blockers.length === 0 ? GATE_STATUS_PASSED : GATE_STATUS_FAILED, blockers);
}
