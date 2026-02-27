# CLAUDE.md — SVGExtrude

## Project Overview

This is a single-file **BowlerStudio Groovy script** that converts an SVG file (with named Inkscape layers) into 3D CAD objects using Constructive Solid Geometry (CSG). It is designed to run inside the [BowlerStudio](https://github.com/NeuronRobotics/BowlerStudio) robotics IDE, not as a standalone application.

**Original author:** Kevin Harrington (mad.hephaestus@gmail.com)

---

## Repository Structure

```
SVGExtrude_schpet0815/
└── SVGExtrude.groovy    # The entire application — a single 33-line Groovy script
```

There are no subdirectories, no build files, no test files, and no CI/CD configuration.

---

## Technology Stack

| Component | Details |
|-----------|---------|
| Language | Groovy (JVM) |
| Runtime | BowlerStudio scripting engine |
| 3D geometry | `eu.mihosoft.vrl.v3d` (VRL-Studio JCSG library) — `CSG`, `Extrude`, `Polygon` |
| SVG parsing | `eu.mihosoft.vrl.v3d.svg.SVGLoad` |
| Script engine | `com.neuronrobotics.bowlerstudio.scripting.ScriptingEngine` |
| External asset | `drawing.svg` fetched at runtime from `https://github.com/madhephaestus/SVGBowlerExtrude.git` (master branch) |

All dependencies are provided at runtime by the BowlerStudio environment. There is no package manager, Maven POM, or Gradle build file.

---

## What the Script Does

1. **Fetches** `drawing.svg` from an external Git repository at runtime via `ScriptingEngine.fileFromGit(...)`.
2. **Parses** the SVG and extracts named Inkscape layers.
3. **Extrudes** each layer to a different 3D height using CSG operations:
   - `1-holes` → 10 mm (used as subtraction mask)
   - `2-outsides` → 10 mm, then subtract `holeParts` (Boolean difference)
   - `3-boarder` → 5 mm
   - `4-star` → 2 mm
4. **Returns** an array of two CSG objects:
   - `CSG.unionAll([boarderParts, outsideParts])` — combined body with holes
   - The star layer as a separate object

The return value is consumed by BowlerStudio to render the 3D model in its viewer.

---

## Running the Script

Run `SVGExtrude.groovy` by opening it inside **BowlerStudio** and executing it through the IDE's script runner. There is no CLI entrypoint or build step.

Requirements:
- BowlerStudio installed and running
- Internet access (to fetch `drawing.svg` from GitHub on first run; it is cached locally by `ScriptingEngine`)

---

## Key Conventions

- **No build system.** Do not add Maven, Gradle, or npm tooling unless explicitly requested.
- **No tests.** There is no test framework. The script is validated visually in BowlerStudio.
- **Layer naming matters.** SVG layers in `drawing.svg` must match the string names used in `extrudeLayerToCSG(depth, "layer-name")` calls exactly. Layer names follow the Inkscape convention used in the source SVG.
- **CSG operations.** `.difference()` subtracts one solid from another (Boolean subtraction). `CSG.unionAll()` merges a list of solids into one.
- **Script returns a value.** BowlerStudio scripts communicate results by returning a value (array, CSG object, etc.) from the script body — not via a `main()` method.
- **Extrusion depths are in millimeters.**

---

## Making Changes

### Adjusting extrusion depths
Change the numeric first argument to `extrudeLayerToCSG(depth, layerName)`:
```groovy
def boarderParts = s.extrudeLayerToCSG(5, "3-boarder")  // change 5 to desired mm
```

### Adding a new layer
Add a line following the same pattern and include the result in the return array or union:
```groovy
def myLayer = s.extrudeLayerToCSG(3, "5-myLayer")
return [CSG.unionAll([boarderParts, outsideParts, myLayer]), s.extrudeLayerToCSG(2, "4-star")]
```

### Changing the source SVG
Update the arguments to `ScriptingEngine.fileFromGit(...)`:
```groovy
File f = ScriptingEngine.fileFromGit(
    "https://github.com/your-org/your-repo.git",
    "main",
    "path/to/drawing.svg"
)
```

---

## Git Workflow

- Primary branch: `master`
- Development branches follow the pattern: `claude/<description>`
- Commit messages are short and descriptive (see history: "adding comments", "updating the extrude", "layer splitting")
- No PR or review process is configured

---

## What Does Not Exist (do not add without explicit request)

- Tests or test framework
- Build scripts (`Makefile`, `build.gradle`, `pom.xml`)
- CI/CD pipelines
- Linting or formatting configuration
- Docker configuration
- README.md
- Environment variable files
