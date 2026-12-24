import {
  ALLOWLISTED_TOOL_IDS,
  ALLOWLISTED_TOOL_PARAM_CATALOG,
  STRINGS_ENCODINGS,
  STRINGS_OFFSET_RADICES,
  TSHARK_MODES,
  countModifiedAdvancedParams,
  createInitialToolParamsDraftMap,
  isToolDraftModified,
  resetSingleToolParamsDraft,
  toolHasAdvancedParams,
  validateAndBuildToolParams,
  type AllowlistedToolId,
  type StringsEncoding,
  type StringsOffsetRadix,
  type TsharkMode,
} from "./toolParamsState";

function assert(condition: boolean, message: string): void {
  if (!condition) {
    throw new Error(`Assertion failed: ${message}`);
  }
}

function assertEqual<T>(actual: T, expected: T, message: string): void {
  if (actual !== expected) {
    throw new Error(`${message}: expected ${String(expected)}, got ${String(actual)}`);
  }
}

function runToolParamsStateTests(): number {
  let passed = 0;

  // 1. Catalog completeness across all 11 allowlisted tools
  {
    assertEqual(ALLOWLISTED_TOOL_IDS.length, 11, "11 allowlisted tools");
    assertEqual(
      JSON.stringify(ALLOWLISTED_TOOL_PARAM_CATALOG.file.map((p) => p.name)),
      JSON.stringify(["brief", "mime"]),
      "file params",
    );
    assertEqual(
      JSON.stringify(ALLOWLISTED_TOOL_PARAM_CATALOG.strings.map((p) => p.name)),
      JSON.stringify(["min_len", "encoding", "offset_radix"]),
      "strings params",
    );
    assertEqual(
      JSON.stringify(ALLOWLISTED_TOOL_PARAM_CATALOG.exiftool.map((p) => p.name)),
      JSON.stringify(["json_output", "numeric"]),
      "exiftool params",
    );
    assertEqual(
      JSON.stringify(ALLOWLISTED_TOOL_PARAM_CATALOG.binwalk.map((p) => p.name)),
      JSON.stringify(["verbose", "search_all"]),
      "binwalk params",
    );
    assertEqual(
      JSON.stringify(ALLOWLISTED_TOOL_PARAM_CATALOG.tshark.map((p) => p.name)),
      JSON.stringify(["mode", "max_packets"]),
      "tshark params",
    );

    assertEqual(toolHasAdvancedParams("file"), false, "file basic only");
    assertEqual(toolHasAdvancedParams("tshark"), false, "tshark basic only");
    assertEqual(toolHasAdvancedParams("strings"), true, "strings has advanced options");
    assertEqual(toolHasAdvancedParams("exiftool"), true, "exiftool has advanced options");
    assertEqual(toolHasAdvancedParams("binwalk"), true, "binwalk has advanced options");
  }
  passed += 1;

  // 2. Exact safe backend defaults for every tool
  {
    const defaults = createInitialToolParamsDraftMap();
    for (const tid of ALLOWLISTED_TOOL_IDS) {
      assertEqual(isToolDraftModified(tid, defaults), false, `${tid} starts unmodified`);
      assertEqual(countModifiedAdvancedParams(tid, defaults), 0, `${tid} starts with 0 advanced`);
    }

    const rFile = validateAndBuildToolParams("file", defaults);
    assert(rFile.valid, "file defaults valid");
    if (rFile.valid) {
      assertEqual(
        JSON.stringify(rFile.params),
        JSON.stringify({ brief: false, mime: false }),
        "file default payload",
      );
    }

    const rStrings = validateAndBuildToolParams("strings", defaults);
    assert(rStrings.valid, "strings defaults valid");
    if (rStrings.valid) {
      assertEqual(
        JSON.stringify(rStrings.params),
        JSON.stringify({ min_len: 4, encoding: "s", offset_radix: "x" }),
        "strings default payload",
      );
    }

    const rExif = validateAndBuildToolParams("exiftool", defaults);
    assert(rExif.valid, "exiftool defaults valid");
    if (rExif.valid) {
      assertEqual(
        JSON.stringify(rExif.params),
        JSON.stringify({ json_output: false, numeric: false }),
        "exiftool default payload",
      );
    }

    const rBinwalk = validateAndBuildToolParams("binwalk", defaults);
    assert(rBinwalk.valid, "binwalk defaults valid");
    if (rBinwalk.valid) {
      assertEqual(
        JSON.stringify(rBinwalk.params),
        JSON.stringify({ search_all: false, verbose: false }),
        "binwalk default payload",
      );
    }

    const rTshark = validateAndBuildToolParams("tshark", defaults);
    assert(rTshark.valid, "tshark defaults valid");
    if (rTshark.valid) {
      assertEqual(
        JSON.stringify(rTshark.params),
        JSON.stringify({ mode: "summary", max_packets: 500 }),
        "tshark default payload matches backend max_packets=500",
      );
    }
  }
  passed += 1;

  // 3. Non-default valid options across every enum/range boundary and per-tool reset isolation
  {
    let drafts = createInitialToolParamsDraftMap();
    drafts = {
      ...createInitialToolParamsDraftMap(),
      file: { brief: true, mime: true },
      strings: { minLenInput: "64", encoding: "l", offsetRadix: "none" },
      exiftool: { jsonOutput: true, numeric: true },
      binwalk: { searchAll: true, verbose: true },
      tshark: { mode: "tls", maxPacketsInput: "5000" },
    };

    assertEqual(countModifiedAdvancedParams("strings", drafts), 2, "strings 2 advanced modified");
    assertEqual(countModifiedAdvancedParams("exiftool", drafts), 1, "exiftool 1 advanced modified");
    assertEqual(countModifiedAdvancedParams("binwalk", drafts), 1, "binwalk 1 advanced modified");

    for (const enc of STRINGS_ENCODINGS) {
      const res = validateAndBuildToolParams("strings", {
        ...drafts,
        strings: { minLenInput: "3", encoding: enc, offsetRadix: "d" },
      });
      assert(res.valid && res.params.encoding === enc, `strings encoding ${enc} valid`);
    }
    for (const rad of STRINGS_OFFSET_RADICES) {
      const res = validateAndBuildToolParams("strings", {
        ...drafts,
        strings: { minLenInput: "12", encoding: "S", offsetRadix: rad },
      });
      assert(res.valid && res.params.offset_radix === rad, `strings radix ${rad} valid`);
    }
    for (const mode of TSHARK_MODES) {
      const res = validateAndBuildToolParams("tshark", {
        ...drafts,
        tshark: { mode, maxPacketsInput: "5000" },
      });
      assert(res.valid && res.params.mode === mode && res.params.max_packets === 5000, `tshark mode ${mode} valid`);
    }

    // Resetting strings preserves customized tshark/binwalk/file/exiftool inputs
    const afterStringsReset = resetSingleToolParamsDraft(drafts, "strings");
    assertEqual(isToolDraftModified("strings", afterStringsReset), false, "strings reset to default");
    assertEqual(isToolDraftModified("tshark", afterStringsReset), true, "tshark draft preserved");
    assertEqual(afterStringsReset.tshark.maxPacketsInput, "5000", "tshark 5000 preserved");
  }
  passed += 1;

  // 4. Client-side validation rejects out-of-range, non-integer, blank, and injected enum values while preserving draft
  {
    const base = createInitialToolParamsDraftMap();

    for (const badMin of ["", "2", "65", "4.5", "-4", "4;id", "abc"]) {
      const draftWithBad = {
        ...base,
        strings: { ...base.strings, minLenInput: badMin },
      };
      const res = validateAndBuildToolParams("strings", draftWithBad);
      assertEqual(res.valid, false, `strings min_len='${badMin}' rejected`);
      if (!res.valid) {
        assert(Boolean(res.fieldErrors.min_len), "min_len fieldError populated");
      }
      // Draft object remains untouched so user input is preserved
      assertEqual(draftWithBad.strings.minLenInput, badMin, "user input preserved on validation error");
    }

    for (const badCap of ["", "0", "5001", "10.2", "-1", "100 && whoami"]) {
      const draftWithBad = {
        ...base,
        tshark: { ...base.tshark, maxPacketsInput: badCap },
      };
      const res = validateAndBuildToolParams("tshark", draftWithBad);
      assertEqual(res.valid, false, `tshark max_packets='${badCap}' rejected`);
      if (!res.valid) {
        assert(Boolean(res.fieldErrors.max_packets), "max_packets fieldError populated");
      }
    }

    const injectedStrings = {
      ...base,
      strings: {
        minLenInput: "5",
        encoding: "s; /bin/sh" as unknown as StringsEncoding,
        offsetRadix: "-e" as unknown as StringsOffsetRadix,
      },
    };
    const injStrRes = validateAndBuildToolParams("strings", injectedStrings);
    assertEqual(injStrRes.valid, false, "injected strings encoding/radix rejected");

    const injectedTshark = {
      ...base,
      tshark: {
        mode: "summary -w /tmp/pwn" as unknown as TsharkMode,
        maxPacketsInput: "100",
      },
    };
    const injTshRes = validateAndBuildToolParams("tshark", injectedTshark);
    assertEqual(injTshRes.valid, false, "injected tshark mode rejected");

    const badToolRes = validateAndBuildToolParams("bash" as unknown as AllowlistedToolId, base);
    assertEqual(badToolRes.valid, false, "unknown tool_id rejected");

    const rReadelf = validateAndBuildToolParams("readelf", base);
    assert(rReadelf.valid && rReadelf.params.section === "headers" && rReadelf.params.wide === true, "readelf defaults valid");
    const rReadelfCustom = validateAndBuildToolParams("readelf", {
      ...base,
      readelf: { section: "symbols", wide: false },
    });
    assert(
      rReadelfCustom.valid && rReadelfCustom.params.section === "symbols" && rReadelfCustom.params.wide === false,
      "readelf custom params valid",
    );
    const rReadelfBad = validateAndBuildToolParams("readelf", {
      ...base,
      readelf: { section: "bad;id" as unknown as "headers", wide: true },
    });
    assertEqual(rReadelfBad.valid, false, "invalid readelf section rejected");

    const rObjdump = validateAndBuildToolParams("objdump", base);
    assert(rObjdump.valid && rObjdump.params.mode === "headers" && rObjdump.params.intel_syntax === true, "objdump defaults valid");
    const rObjdumpBad = validateAndBuildToolParams("objdump", {
      ...base,
      objdump: { mode: "evil" as unknown as "headers", intelSyntax: true },
    });
    assertEqual(rObjdumpBad.valid, false, "invalid objdump mode rejected");

    const rPdfid = validateAndBuildToolParams("pdfid", base);
    assert(rPdfid.valid && rPdfid.params.all_names === false && rPdfid.params.extra === false, "pdfid defaults valid");
    const rSevenz = validateAndBuildToolParams("sevenz", base);
    assert(rSevenz.valid && rSevenz.params.technical === true, "sevenz defaults valid");
    const rSteg = validateAndBuildToolParams("steghide_info", base);
    assert(rSteg.valid && Object.keys(rSteg.params).length === 0, "steghide_info defaults valid");
    const rUpx = validateAndBuildToolParams("upx_info", base);
    assert(rUpx.valid && rUpx.params.test_integrity === false, "upx_info defaults valid");
  }
  passed += 1;

  return passed;
}

const count = runToolParamsStateTests();
console.log(`toolParamsState unit tests passed: ${count}/4`);
