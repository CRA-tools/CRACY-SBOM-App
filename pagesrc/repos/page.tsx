// Vulnerability Management Platform — DARK THEME
// CISA 5 table + expanded Threat Intel Coverage panel
// EPSS now wired to the real "epss snapshot" table (full daily dump) — queried by CVE, not bulk-fetched.

import { useState, useEffect, useRef, useMemo, useCallback, useContext, createContext, Fragment } from "react";
import { useCanManageConnections } from "@/app/(main)/app/components/dataRequest";
import { entityVerbs, useAppAccessInfo } from "@/app/lib/appAccess";
import { readAllByKey, readRowByKey } from "@/app/lib/recordPages";
import { addRepoNotice, sourcesNoScansLine, limitLabel, mayRemove, REMOVE_ROLES, showRemoveRoles, newestSbomScans, noResultAfterMs, analyserRowsQuery, sbomScanFailure, readTargets, removeThenRead, newestRead, readUntilGone, sourcesShown, heldForRow, cardExploited, cardNoClean, exploitedTile, noVulnsWords, ROWS_MISSING, sourceTotal, okAwaits, okRead, scanRunning, removing, REMOVE_RELOAD_MS, removeRepoRow, removeGoneSaid, addSbomNotice, ADD_SBOM_ROLES, handAddedSources, handAddedSbomSourcesFor, goneSources, beneath, alsoGoes, shortUrl, runScan, saveIfNew, addRepoSave, sbomSource, rowTime, isOutcome, startedScans, rememberStart, scanningKeys, SETTLE, wholeRead, readShown, uploadedSbomIds, SBOM_ACCEPT, AddSbomFlow, storedForms, formsFilter, type AddSbomState, type RemoveWith, type Target } from "@/app/lib/sbomTargets";
import { notMatchedWords, tileWords, vulnCoverage } from "@/app/lib/vulnCoverage";
import { allClearHold, cvesFrom, dashboardFeedLoading, exploitedCves, listedRow, rowsByCve, sourceCsvLine, SOURCE_CSV_HEADER, threatIntelEmpty, topEpssRow, vulnsCsvLine, VULNS_CSV_HEADER, exploitedWait, feedChecked, grypeDbStatus, GRYPE_DB_FRESH_H, type GrypeDb, feedRetry as makeFeedRetry, manualCves, manualFeedRead, manualFeedState, newestRowState, remediationCounts, runFeedPass, worklistLookup, worklistOrder, worklistRow, type FeedRetry, type ManualFeed } from "@/app/lib/feedStatus";
import { homeSection, NAV_ITEMS, type NavPage } from "@/app/lib/homeSections";

const C = {
  bg:"#070d1a", surface:"#0f1829", surface2:"#162034", surface3:"#1d293f",
  bd:"rgba(148,163,184,0.12)", bd2:"rgba(148,163,184,0.22)",
  tp:"#e6edf6", ts:"#93a4bd", tt:"#64748b",
  acc:"#5b9dff", ok:"#34d399", dng:"#f87171", kev:"#fb923c", teal:"#2dd4bf",
  sidebar:"#0a1120",
};

const PACKAGES_TS      = "t0c330608745a40df983170261ef471ae";
const RELATIONSHIPS_TS = "t24473218a0704d3ab963d38676d27b77";
const MANUAL_TS        = "tdb8f8fed29314fc0ab634674c79c1b92";
const METADATA_TS      = "t58a27b30db714e1da614fd3a2e53e373";
const VULN_TS          = "t3c03a3c951b94ab3b042a1b57a419893";

// ── CISA 5 (new table) ────────────────────────────────────────────
// "CISA first" is the real, populated CISA KEV catalog (~1,629 rows). The old "CISA 5"
// table (t391e85…) has no data table at all (only _logs), which is why CISA was always
// empty + timing out. Columns: cveID, vendorProject, product, dateAdded, dueDate.
const KEV7_TS         = "t4a05d3e32af64685b5c8fb2415dd6bfe";
const KEV7_CVE_TAG    = "t3cecd8869ee14b87abdd44f69a788ebe"; // cveID
const KEV7_VENDOR_TAG = "t950a2d90cd7842f18f1865db385e232a"; // vendorProject
const KEV7_PROD_TAG   = "tbf52f48fde584ec5a44f3106cca07563"; // product
const KEV7_DATE_TAG   = "t6359289c88854a7b9cbc5513e0035e07"; // dateAdded
const KEV7_DUE_TAG    = "t95236a4deb7e48c594e191966c27b1a0"; // dueDate
const KEV7_TAG: Record<string,string> = {
  [KEV7_CVE_TAG]:"cve_id",[KEV7_VENDOR_TAG]:"vendor",[KEV7_PROD_TAG]:"product",
  [KEV7_DATE_TAG]:"date_added",[KEV7_DUE_TAG]:"due_date",
  cveID:"cve_id",vendorProject:"vendor",product:"product",dateAdded:"date_added",dueDate:"due_date",
  cve_id:"cve_id",vendor:"vendor",date_added:"date_added",due_date:"due_date",
};

// ── ENISA KEV ─────────────────────────────────────────────────────
const ENISA_TS          = "td9916c6ae3b844bf9c5142c792399a3b"; // "ENISA KEV" table (EUVD exploited, ~1,634)
const ENISA_CVE_TAG     = "ta037585e9125490abf7a7156db2b4eb4";
const ENISA_EUVD_TAG    = "t1e4a1c72161f425ab4d1df5dce33afe7";
const ENISA_SCORE_TAG   = "td6dc9d85a698498487a8399ece0cb411";
const ENISA_EPSS_TAG    = "t17e7196127944ac39cc2f3aeffaf5060";
const ENISA_EXPL_TAG    = "t0505acc5b98843fb94645e48edb85d8c";
const ENISA_UPD_TAG     = "t6c2b00c7b3b04762903bc7201b22476e";
const ENISA_TAG: Record<string,string> = {
  [ENISA_CVE_TAG]:"cve_id",[ENISA_EUVD_TAG]:"euvd_id",[ENISA_SCORE_TAG]:"base_score",
  [ENISA_EPSS_TAG]:"epss",[ENISA_EXPL_TAG]:"exploited_since",[ENISA_UPD_TAG]:"date_updated",
  cve_id:"cve_id",euvd_id:"euvd_id",base_score:"base_score",epss:"epss",
  exploited_since:"exploited_since",date_updated:"date_updated",
};

// ── EPSS (table "epss snapshot" — full daily dump; queried per-CVE, never bulk-fetched) ──
// "Grype database" (sbom): the vulnerability database's status, reported by SBOM scans (R-116).
const GRYPE_DB_TS="t83dea4c86b8d456186b83bad2240e02b",GRYPE_DB_STATUS_TAG="tab3294c22d9940909b60c851facb287c";
const EPSS_TS       = "t86a65839c58c4a5192dfb52eba20c0e3";
const EPSS_CVE_TAG  = "t4ba4da24366545e6b2a8add653b12962"; // column "cve"
const EPSS_SCORE_TAG= "t65292f2d51ef454fbf67267518efc931"; // column "epss"
const EPSS_PCT_TAG  = "t54a2e11693f94071853a5dae206caa91"; // column "percentile"
const EPSS_TAG: Record<string,string> = {
  [EPSS_CVE_TAG]:"cve_id",[EPSS_SCORE_TAG]:"epss_score",[EPSS_PCT_TAG]:"percentile",
  cve_id:"cve_id",epss_score:"epss_score",percentile:"percentile",
  cve:"cve_id",epss:"epss_score",
};

type Kev7Row  = Record<string,string> & { cve_id?:string; vendor?:string; product?:string; date_added?:string; due_date?:string };
type EnisaRow = Record<string,string> & { cve_id?:string; euvd_id?:string; base_score?:string; epss?:string; exploited_since?:string; date_updated?:string };
type EpssRow  = Record<string,string> & { cve_id?:string; epss_score?:string; percentile?:string; date?:string };

const PKG_TAG: Record<string,string> = {
  "t2429efccfb9846958e2d7f13ba4dfd19":"pkg_id","tdbad6d8e49724b80aa89b6178a77850a":"name",
  "t623cbae96ce745f5b0135df483453ccb":"version","tbfd4f5cf111f4431a009a2184cb09f36":"type",
  "teeba9167d3ba47ecb410a04b10523d01":"language","td9fd7a6fce294aaa8bb5a5619ce712bd":"licenses",
  "tc5bff20dd02a4808b3aae6f7a7e6ee48":"location","tb9732034f131499193a4bcd5f27ca3e0":"source_url",
  pkg_id:"pkg_id",name:"name",version:"version",type:"type",
  language:"language",licenses:"licenses",location:"location",source_url:"source_url",
};
const REL_TAG: Record<string,string> = {
  "tdac53ebd607e4d399cd22ab38ffd80a5":"from_pkg_id","t2c72fc423b53430cbfaebc402b73d508":"to_pkg_id",
  "te88ff2d7c49848e0a2e6f7c56ebe3975":"rel_type","tb46c98ef1128448aa3240109ebce908c":"source_url",
  from_pkg_id:"from_pkg_id",to_pkg_id:"to_pkg_id",rel_type:"rel_type",source_url:"source_url",
};
const META_TAG: Record<string,string> = {
  "t1eef89ab0a6f4b2dbde5f4917956581c":"source_url","t3d72f30d409542b8b9169a20991800fa":"url_type",
  "tbaadbf7b32a1457fa40289d2328d02ab":"scan_at","t5d775a2fbfe848ff9cae97124b8a4a03":"total_packages",
  "td79a59bbb9b34b2c851730d5edc19ac9":"total_rels","t4603e21a97534668b58d13e0b96526ac":"total_vulns",
  "tfb50a8e83341496596b999c6f822a58b":"vuln_status",
  source_url:"source_url",url_type:"url_type",scan_at:"scan_at",
  total_packages:"total_packages",total_rels:"total_rels",total_vulns:"total_vulns",vuln_status:"vuln_status",
};
const VULN_TAG: Record<string,string> = {
  "t2ae1be109fb74d79a1263a3e6e1870ce":"pkg_id","tcbfe31d7dd5348508cdbb76fab4ddc2e":"vulnerability_id",
  "tb60c75ce18524061a31619375f6eee8e":"severity","t11c5c5a9f4a44ea5bc4ce3fedfef45ca":"score",
  "tdab48d2acfee46a889976521e3831e85":"fixed_version","t9c1af3192d694e76bcc8b5b12fd78068":"description",
  "t4a923bc3823f484c98cccf18a44c609a":"cve_urls","tc1d308f2533142b8a1e8f0d81a9404dc":"source_url",
  pkg_id:"pkg_id",vulnerability_id:"vulnerability_id",severity:"severity",score:"score",
  fixed_version:"fixed_version",description:"description",cve_urls:"cve_urls",source_url:"source_url",
};

// ── Scan analysers (AnalyserResult) ──
// The SBOM connector's analysers (a target's AI models, Python usage and Ansible boxes on the
// Connections page) write to six app-owned Events TableSpaces, one row set per run, joined to a source by source_url (the newest scan's rows). The status table names each source's latest run.
const AN_STATUS_TS        = "t3a722514510051669d93608e0db0061c";
const AI_MODELS_TS        = "t07547e77758658c1abf8cc55eef6d3f3";
const AI_FINDINGS_TS      = "ta6d5697baecd55c39e31730b86934fab";
const PY_USAGE_TS         = "tbd0cf358545a55d38ad4a96bc41a8056";
const ANSIBLE_DEPS_TS     = "t622d7a2416da566196dd1aac1d0fe254";
const ANSIBLE_FINDINGS_TS = "t52f06ded5e155421be334afda23aebfa";
// Each analyser is shown by the name of the tool that runs it (R-012); `what` is its tooltip.
const ANALYSERS=[{id:"ai-models",label:"AIBoMGen",what:"Which AI models the code uses, and their findings"},{id:"python-usage",label:"SBOM-Augmentor",what:"Which Python packages the code really imports"},{id:"ansible",label:"InfraMapper",what:"Which Ansible modules the playbooks use, and their weaknesses"}] as const;
// Rows may come back keyed by column XUID or by column name: map both to the name.
const tagMap=(cols:Record<string,string>)=>{const m:Record<string,string>={};for(const [x,n] of Object.entries(cols)){m[x]=n;m[n]=n;}return m;};
const AN_STATUS_TAG=tagMap({ta0a65c0825a4573f8be63d9f1b0cce2b:"scan_xuid",tbf13c4576c045d2181fbc4491b8d55bf:"source_url",t03476fc751925757a1be1bf0345229f4:"analyser",t4c59ea4019e85d2eb061455c709fcdf5:"status",t0ee315f744345650be4ae3860a2f420e:"words",t96ffc0b4a1825713aa284e21200e8b80:"commit",td10c94c8f6da5fb8954f261fccc015d5:"rows_commit",t0cf2d763893d504088155dfdcd08e0ff:"rows_at",tc498d14a2e8d59fab879df982e6e71c6:"models",t9dc43545ce2f5c179103667d49d645de:"findings",t0c75109057a4583ea644cdeb3f398f94:"packages"});
const AI_MODEL_TAG=tagMap({tf595bacfb6a357abb626cb7115d8d509:"scan_xuid",tc40abd1467a85994955b2a3604a871b2:"source_url",t44f66a22ead95436b06232c3ea78541a:"model_id",t8b84c10fa46a52f492513ef5fdceb54b:"name",t0d536fd872b550a0a7357beb27e8aa3d:"revision",tc5e52057d3d05a1d832dcde65a236ab6:"licence",tf10c2076c2f95cc2b6f8a006a0afadf7:"task",te64426847dac51ee9a60c26c824c538b:"datasets",tb6a2704697a150dcb589372fa1ca7da4:"completeness",tac379b02486654158b63b3c990f79297:"missing",t932953dcf1145dd19bee677aaf416296:"found_in",tb9856631830c5e11af93af85711633f0:"ai_bom"});
const AI_FINDING_TAG=tagMap({ta33d5a07f8aa57ab897583d84a96c267:"scan_xuid",t9d403dc2325b5b06b2b478b7180218e4:"source_url",td970fbce6d2c58edb66bf937972d0c12:"kind",t162dba5d09ad588eab58fde1dff8b216:"id",t8eef6690938550118b25b330dc77980e:"severity",td31ef3d3982958f08ba57363297c4742:"subject",t61c2725b40e55f00a102bf6eb601b6e6:"location",t05e95e64c8fd5b95a94762e955763c9d:"title",t8e059e94057551ffbc619adcb2c5337e:"detail",t16fa288ffc8b5bc49d80b5bc514cd1f7:"scanner",t29ffd08777a15cdeb268ed93fb761a14:"link"});
const PY_USAGE_TAG=tagMap({t919bf489a15b5732bc9d323c9db6cc6c:"scan_xuid",te1207750d663515ab53c38919a4c4944:"source_url",t1c2626068b1c5edea8c215ce6009f43d:"package_id",te26b2308e2d45d268cd21ae2a0be5cc6:"name",tf8a90e11673153ae96f555fb39092ad3:"version",t78a2338e28fa5ad7ba430ab821f43d52:"usage",t9249f1ff67ac5922bce43c6f260fd4ec:"words"});
const ANSIBLE_DEP_TAG=tagMap({t91d4e4cd5cfe5aeea668f0a90df07145:"scan_xuid",t996c75d524895f96a64e1a1da311716b:"source_url",t9c8ab02e463552b493214586acfcefd9:"module",t01340d9a51b0543a908a3968f6e8edcc:"depends_on",ta0fc1363d0895020b063d0f8cd87a756:"kind",t24e0fabff1cc501692bab306be01c810:"where"});
const ANSIBLE_FINDING_TAG=tagMap({tb599e71b64ee530390c7335397688430:"scan_xuid",td3fd107864425ec0b380cba31e2d240b:"source_url",t4cd6272a53595221926b47b96e9523bd:"kind",t40dd80570cc2574d929cdfc73737bec4:"id",t4ce6bd70d41b54298493032e9d7c8814:"severity",t89b1a25b28b05ef3bec68a1f3a38411b:"subject",tea40636c43fb53508b508c81ca9d69b8:"location",t382d8e0a4bc15fc68a88094fe5bf00c2:"title",tc33918e879db50a894af73286f02a911:"detail",tec5e5a4f44ea5bbb9aeaf5107b4b3379:"scanner",t939e8a0710ec5770ba1bfb8dd3cf8a25:"link"});
// The analyser name of the connector's scan row on Analyser status (T1906).
const SCAN_ROW="scan";
// Every analyser row carries `scan`: its target's name, the key the rest of the page uses for a source.
type AnStatus = { scan:string;scan_xuid:string;source_url:string;analyser:string;status:string;words:string;commit:string;rows_commit:string;rows_at:number;models:number;findings:number;packages:number;at:number };
type AiModel = { scan:string;scan_xuid:string;source_url:string;model_id:string;name:string;revision:string;licence:string;task:string;datasets:string[];completeness:number;missing:string[];found_in:string[];ai_bom:any };
type AnFinding = { scan:string;scan_xuid:string;source_url:string;kind:string;id:string;severity:string;subject:string;location:string;title:string;detail:string;scanner:string;link:string };
type PyUsage = { scan:string;scan_xuid:string;source_url:string;package_id:string;name:string;version:string;usage:string;words:string };
type AnsibleDep = { scan:string;scan_xuid:string;source_url:string;module:string;depends_on:string;kind:string;where:string[] };
// scans: the newest `scan` row per target address (scanKey), the connector's own word on how
// its last scan ended (platform CC-108, T1906): failed with its reason, or ok. Not an analyser.
// sbomScans: the newest `scan` row per uploaded SBOM, keyed by its target id (sbom:<id>/, T1937).
type AnalyserData = { status:Record<string,Record<string,AnStatus>>;scans:Record<string,AnStatus>;sbomScans:Record<string,AnStatus>;models:AiModel[];aiFindings:AnFinding[];usage:PyUsage[];ansibleDeps:AnsibleDep[];ansibleFindings:AnFinding[] };
const EMPTY_AN:AnalyserData={status:{},scans:{},sbomScans:{},models:[],aiFindings:[],usage:[],ansibleDeps:[],ansibleFindings:[]};
// List fields and ai_bom are JSON text; a value that does not parse counts as empty.
const pj=(v:any,fb:any)=>{if(v===undefined||v===null||v==="")return fb;if(typeof v!=="string")return v;try{return JSON.parse(v);}catch{return fb;}};
const pjList=(v:any):string[]=>{const a=pj(v,[]);return Array.isArray(a)?a.map(x=>typeof x==="string"?x:JSON.stringify(x)):[];};
const toNum=(v:any)=>{const n=Number(v);return Number.isFinite(n)?n:0;};
// An analyser has rows to show when its latest run is ok, or failed/skipped with an earlier run's rows.
const anHasRows=(st?:AnStatus):st is AnStatus=>!!st&&(st.status==="ok"||((st.status==="failed"||st.status==="skipped")&&!!st.rows_commit));

type Row = Record<string,string>;
type PkgRow  = Row & { pkg_id?:string;name?:string;version?:string;type?:string;language?:string;licenses?:string;location?:string;source_url?:string };
type RelRow  = Row & { from_pkg_id?:string;to_pkg_id?:string;rel_type?:string;source_url?:string };
type MetaRow = Row & { source_url?:string;url_type?:string;scan_at?:string;total_packages?:string;total_rels?:string;total_vulns?:string;vuln_status?:string;stored_urls?:string;partial?:string };
// stored_urls: the forms the Metadata rows of a source were written in, one a line (R-017, T2043).
const addForms=(a:string|undefined,...more:string[])=>[...new Set([...(a?a.split("\n"):[]),...more])].filter(Boolean).join("\n");
type VulnRow = Row & { pkg_id?:string;vulnerability_id?:string;cve?:string;severity?:string;score?:string;fixed_version?:string;description?:string;cve_urls?:string;source_url?:string };

function fmtTime(ts:number){if(!ts)return"";const d=new Date(ts);return String(d.getHours()).padStart(2,"0")+":"+String(d.getMinutes()).padStart(2,"0")+":"+String(d.getSeconds()).padStart(2,"0");}
function repoName(url:string){if(!url)return"";const cleaned=shortUrl(url);const parts=cleaned.split("/");return parts[parts.length-1]||cleaned;}
// One name per data source, the same on every page: a repo by its name, an uploaded SBOM by its
// file name, manual entries as such.
function sourceName(su:string){su=String(su||"").trim();if(!su)return"unknown";if(su.startsWith("manual:"))return"Manual entries";const sb=sbomSource(su);if(sb)return sb.file||sb.id;return repoName(su)||su;}
function srcOf(v:any):string{const su=String(v?.source_url||"");const pid=String(v?.pkg_id||"");if(su.startsWith("sbom:"))return "upload";if(pid.startsWith("manual:"))return "manual";return "repo";}
// ── Shared alias resolver ────────────────────────────────────────
// Scanners report a vuln under EITHER a CVE id or a GHSA id. The intel tables
// (EPSS / CISA KEV / ENISA) are keyed by CVE ONLY, so querying them with a GHSA
// matches nothing. The CVE always exists inside the row's cve_urls field (NVD
// links like .../CVE-2026-34519) — pull it out and query with that instead.
// Accepts rows from either pipeline: repo rows use vulnerability_id, grype
// findings rows use cve_id.
// cvesFrom lives in app/lib/feedStatus.ts (T2301).

// ── Advisory links + vulnerability detail ────────────────────────
// Official page for a vulnerability ID: GitHub for GHSA, NVD for CVE, the Go
// vulnerability database for GO-…; anything else (Debian, Alpine, …) falls back
// to the first reference URL the scanner gave us. "" when there is nothing to link.
function advisoryUrl(id:string,refs?:string[]):string{
  const u=String(id||"").trim().toUpperCase();
  if(/^GHSA-/.test(u))return "https://github.com/advisories/"+u;
  if(/^CVE-\d{4}-\d+$/.test(u))return "https://nvd.nist.gov/vuln/detail/"+u;
  if(/^GO-\d{4}-\d+$/.test(u))return "https://pkg.go.dev/vuln/"+u;
  return refs?.[0]||"";
}
// Every reference URL stored on a finding (cve_urls may hold one URL or a list).
function refUrls(v:any):string[]{const s=String(v?.cve_urls??"");return Array.from(new Set(s.match(/https?:\/\/[^\s"',\]]+/g)||[]));}
// The vulnerability ID as a link to its advisory, opening in a new tab. Clicking it
// does not also expand/collapse the row it sits in.
function VulnIdLink({id,refs}:{id:string;refs?:string[]}){
  if(!id)return<>—</>;
  const url=advisoryUrl(id,refs);
  if(!url)return<>{id}</>;
  return<a href={url} target="_blank" rel="noopener noreferrer" onClick={e=>e.stopPropagation()} title={"Open advisory: "+url} style={{color:C.acc,textDecoration:"none"}}>{id}<span style={{fontSize:"0.85em",marginLeft:3}}>↗</span></a>;
}
// ── CI workflow context (R-112, R-211) ──────────────────────────
// A GitHub Action is build tooling: it runs on GitHub's build machines with the repository's
// secrets and never ships with the product. GitHub runs only the workflow files directly in the
// repository's top-level .github/workflows/ folder, so an action found anywhere else (a git
// submodule, a copied-in library) does not run in this repository. With no location we cannot
// tell, so it counts as running: saying "not run" without evidence would hide a real risk.
type CiCtx=""|"ci"|"ci-nested";
function ciContext(p?:{type?:string;location?:string}):CiCtx{
  const t=(p?.type||"").toLowerCase();if(t!=="github-action"&&t!=="github-action-workflow")return"";
  let loc=(p?.location||"").trim();if(!loc)return"ci";
  if(loc.startsWith("./"))loc=loc.slice(1);if(!loc.startsWith("/"))loc="/"+loc;
  return /^\/\.github\/workflows\/[^/]+$/.test(loc)?"ci":"ci-nested";
}
const CI_LABEL:Record<"ci"|"ci-nested",string>={ci:"CI workflow","ci-nested":"CI workflow · not run in this repo"};
const CI_EXPLAIN:Record<"ci"|"ci-nested",string>={
  ci:"A GitHub Action used by this repository's own build workflow. It runs on GitHub's build machines with the repository's secrets; it does not ship with the product.",
  "ci-nested":"A GitHub Action in a workflow file outside the repository's top-level .github/workflows/ folder (for example in a git submodule). GitHub does not run it for this repository.",
};
// Value of the ci_context column in the CSV exports.
const CI_CSV:Record<CiCtx,string>={"":"",ci:"ci-workflow","ci-nested":"ci-workflow-not-run"};
function CiTag({ctx}:{ctx:CiCtx}){
  if(!ctx)return null;
  return<span title={CI_EXPLAIN[ctx]} style={{marginLeft:6,display:"inline-flex",alignItems:"center",fontSize:10.5,fontWeight:500,color:C.ts,background:C.surface2,border:`1px solid ${C.bd}`,borderRadius:4,padding:"1px 6px",whiteSpace:"nowrap",fontFamily:"inherit",verticalAlign:"middle"}}>{CI_LABEL[ctx]}</span>;
}
// How many findings are on GitHub Actions in CI workflows (ci), and how many of those are in a
// workflow GitHub does not run in this repo (nested). Counts findings, not packages. Used by the
// repository header and the Sources page card, so both always show the same numbers.
function ciCounts(vulns:VulnRow[],pkgById:Record<string,PkgRow>):{ci:number;nested:number}{
  let ci=0,nested=0;for(const v of vulns){const c=ciContext(pkgById[v.pkg_id||""]);if(c)ci++;if(c==="ci-nested")nested++;}
  return{ci,nested};
}
const CI_COUNT_EXPLAIN="Findings on GitHub Actions. They affect the build pipeline, not the shipped product; the ones not run in this repo come from workflow files GitHub does not run here.";
// "N in CI workflows · M not run in this repo", beside a repository's severity chips.
function CiCountTag({vulns,pkgById}:{vulns:VulnRow[];pkgById:Record<string,PkgRow>}){
  const{ci,nested}=ciCounts(vulns,pkgById);
  if(!ci)return null;
  return<span title={CI_COUNT_EXPLAIN} style={{fontSize:11,fontWeight:500,color:C.ts,background:C.surface2,border:`1px solid ${C.bd}`,padding:"3px 8px",borderRadius:5}}>{ci} in CI workflows{nested?` · ${nested} not run in this repo`:""}</span>;
}
// Properties marking a CI action in a CycloneDX component or vulnerability (R-211). Only an action
// that does not run here is scope "excluded": one in the repository's own workflow runs with its
// secrets, and tools that skip excluded components must still count it.
function ciProps(p?:PkgRow):{name:string;value:string}[]{
  const c=ciContext(p);if(!c)return[];
  return[{name:"vulnmgt:context",value:"ci-workflow"},...(p?.location?[{name:"vulnmgt:workflow",value:p.location}]:[]),{name:"vulnmgt:runs-in-repo",value:c==="ci"?"true":"false"}];
}
// Small ▸/▾ marker showing a row can be opened.
function RowChevron({open}:{open:boolean}){return<span style={{color:C.tt,display:"inline-block",width:12,marginRight:4}}>{open?"▾":"▸"}</span>;}
// Opened row: where the vulnerability was found and its official advisory.
// (The description has its own column in the table.)
function VulnDetail({id,refs,location,ci}:{id:string;refs:string[];location?:string;ci?:CiCtx}){
  const main=advisoryUrl(id,refs);
  return(<div onClick={e=>e.stopPropagation()} style={{padding:"10px 16px 12px 34px",background:C.surface2,fontSize:12.5,lineHeight:1.6,cursor:"default",textAlign:"left"}}>
    <div><span style={{color:C.tt,fontSize:11,letterSpacing:"0.06em",display:"inline-block",width:80}}>FOUND IN</span><span style={{fontFamily:"ui-monospace,SFMono-Regular,Menlo,monospace",fontSize:12,color:C.ts,wordBreak:"break-all"}}>{location||"—"}</span></div>
    {ci&&<div><span style={{color:C.tt,fontSize:11,letterSpacing:"0.06em",display:"inline-block",width:80}}>CI</span><span style={{color:C.ts}}>{CI_LABEL[ci]}. {CI_EXPLAIN[ci]}</span></div>}
    <div><span style={{color:C.tt,fontSize:11,letterSpacing:"0.06em",display:"inline-block",width:80}}>ADVISORY</span>{main?<a href={main} target="_blank" rel="noopener noreferrer" style={{color:C.acc,wordBreak:"break-all"}}>{main}</a>:<span style={{color:C.tt}}>—</span>}</div>
  </div>);
}
// ── "Likely to be exploited" (EPSS ≥ 50%) ────────────────────────
// EPSS is the probability a CVE is exploited in the next 30 days. CVEs already in
// CISA KEV / ENISA are left out: they are confirmed, not just likely.
const EPSS_LIKELY=0.5;
function likelyExploitedCount(rows:any[],epss:Record<string,any>,kev:Record<string,any>,enisa:Record<string,any>):number{
  const out=new Set<string>();
  for(const r of rows)for(const c of cvesFrom(r)){if(kev[c]||enisa[c])continue;const e=epss[c];const sc=parseFloat(String(e?.epss_score??e?.epss??enisa[c]?.epss??""));if(sc>=EPSS_LIKELY)out.add(c);}
  return out.size;
}
// A row is exploited when CISA KEV or ENISA EUVD lists any CVE behind it (cvesFrom, R-107, T2302).
function rowListed(v:any,kev:Record<string,any>,enisa:Record<string,any>):boolean{const cs=cvesFrom(v);return !!(listedRow(cs,kev)||listedRow(cs,enisa));}
// "N likely to be exploited", shown on the right inside a card's exploited banner.
// Renders nothing when there are none. The tooltip says where the number comes from.
function LikelyTag({n}:{n:number}){
  if(!n)return null;
  return<span title="Not confirmed exploited yet, but EPSS rates these CVEs at 50% or more likely to be exploited in the next 30 days." style={{marginLeft:"auto",display:"inline-flex",alignItems:"center",gap:5,fontSize:12,color:"#fdba74",whiteSpace:"nowrap"}}><EpssIcon size={13} color="#fb923c"/>{n} likely to be exploited</span>;
}

// Single source of truth for scope counts — used by Dashboard, Threat Intel, Feeds, and the sidebar
// so the same concept shows the same number everywhere. One "vuln" = one distinct CVE-or-GHSA id.
function scopeMetrics(vulns:VulnRow[],kev7Lookup:Record<string,Kev7Row>,enisaLookup:Record<string,EnisaRow>,epssLookup:Record<string,EpssRow>){
  const ids=new Set<string>();
  for(const v of vulns){const id=(v.cve||v.vulnerability_id||"").toUpperCase();if(id)ids.add(id);}
  // The feed counts are over the distinct CVEs behind the rows (cvesFrom, R-107, T2302); ids stays the ids as given.
  const cves=exploitedCves(vulns,kev7Lookup,enisaLookup).cves;
  let exploited=0,highEpss=0,epssScored=0,kevMatched=0,enisaMatched=0;
  for(const id of cves){const k=!!kev7Lookup[id],e=!!enisaLookup[id],ep=epssLookup[id];if(k)kevMatched++;if(e)enisaMatched++;if(k||e)exploited++;if(ep)epssScored++;const sc=ep?.epss_score||enisaLookup[id]?.epss;if(sc&&parseFloat(sc)>=0.5)highEpss++;}
  return{findings:vulns.length,distinctVulns:ids.size,ids,cves,exploited,highEpss,epssScored,kevMatched,enisaMatched};
}

type SevKey="critical"|"high"|"medium"|"low"|"negligible"|"unknown";
const SEV_ORDER:SevKey[]=["critical","high","medium","low","negligible","unknown"];
function sevKey(s:string|undefined):SevKey{const v=(s||"").toLowerCase();if(v==="critical")return"critical";if(v==="high")return"high";if(v==="medium")return"medium";if(v==="low")return"low";if(v==="negligible")return"negligible";return"unknown";}
// CVSS v3.1 bands: >=9 critical, 7-8.9 high, 4-6.9 medium, 0.1-3.9 low.
function sevFromScore(score:string|undefined):SevKey|null{const n=parseFloat(score||"");if(isNaN(n)||n<=0)return null;if(n>=9)return"critical";if(n>=7)return"high";if(n>=4)return"medium";return"low";}
// Displayed severity = derived from the CVSS score when present (so badge always matches the
// number, fixing grype's contradictory severity/score fields), else the scanner's severity label.
function sevOf(v:{severity?:string;score?:string}|undefined):SevKey{return sevFromScore(v?.score)??sevKey(v?.severity);}
const SEV_STYLE:Record<SevKey,{fill:string;text:string;dot:string;solid:string;solidText:string;label:string}>={
  critical:{fill:"rgba(255,77,109,0.16)",text:"#ff8fa3",dot:"#ff4d6d",solid:"#ff4d6d",solidText:"#2a0410",label:"CRITICAL"},
  high:{fill:"rgba(255,140,66,0.16)",text:"#ffb787",dot:"#ff8c42",solid:"#ff8c42",solidText:"#3a1a00",label:"HIGH"},
  medium:{fill:"rgba(255,210,63,0.16)",text:"#ffe585",dot:"#ffd23f",solid:"#ffd23f",solidText:"#3a2e00",label:"MEDIUM"},
  low:{fill:"rgba(76,201,240,0.16)",text:"#9be3ff",dot:"#4cc9f0",solid:"#4cc9f0",solidText:"#04243a",label:"LOW"},
  negligible:{fill:"rgba(148,163,184,0.15)",text:"#93a4bd",dot:"#64748b",solid:"#64748b",solidText:"#0b111f",label:"NEGLIGIBLE"},
  unknown:{fill:"rgba(148,163,184,0.12)",text:"#93a4bd",dot:"#64748b",solid:"#64748b",solidText:"#0b111f",label:"UNKNOWN"},
};

function FlameIcon({size=15,color="#fb923c"}:{size?:number;color?:string}){return<svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M12 2C9 6 6 8 6 13a6 6 0 0 0 12 0c0-2-1-4-3-6 0 2-1 3-2 3 1-3-1-6-1-8z"/></svg>;}
function EpssIcon({size=13,color="currentColor"}:{size?:number;color?:string}){return<svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M3 17l6-6 4 4 8-8"/><path d="M17 7h4v4"/></svg>;}
function EcoIcon({type,size=18,color}:{type:string;size?:number;color?:string}){const t=(type||"").toLowerCase();const c=color||"#93a4bd";const sw=1.8;const common={width:size,height:size,viewBox:"0 0 24 24",fill:"none",stroke:c,strokeWidth:sw,strokeLinecap:"round" as const,strokeLinejoin:"round" as const};if(t.includes("npm")||t.includes("javascript")||t.includes("node"))return<svg {...common}><rect x="2" y="4" width="20" height="16" rx="1"/><path d="M6 8h4v8M9 11v5M14 8h4v8M16 8v5"/></svg>;if(t.includes("python")||t.includes("pip")||t.includes("wheel")||t.includes("egg"))return<svg {...common}><path d="M12 2c-3 0-5 1-5 3v4h6v1H5c-2 0-3 2-3 4s1 4 3 4h2v-3c0-2 2-3 4-3h5c2 0 3-2 3-4s-1-4-3-4h-4z"/><circle cx="9" cy="5" r="0.6" fill={c}/></svg>;if(t.includes("go-module")||t.includes("golang")||t==="go")return<svg {...common}><path d="M3 8h6M3 12h6M3 16h6"/><path d="M13 7l5 5-5 5"/></svg>;if(t.includes("rust")||t.includes("cargo"))return<svg {...common}><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/><path d="M12 4v3M12 17v3M4 12h3M17 12h3"/></svg>;if(t==="git-submodule")return<svg {...common}><circle cx="6" cy="6" r="2"/><circle cx="6" cy="18" r="2"/><circle cx="18" cy="12" r="2"/><path d="M6 8v8M8 6h4a4 4 0 0 1 4 4v0"/></svg>;if(t==="copied-library")return<svg {...common}><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>;if(t.includes("docker")||t.includes("oci")||t.includes("image"))return<svg {...common}><rect x="2" y="11" width="3" height="3"/><rect x="6" y="11" width="3" height="3"/><rect x="10" y="11" width="3" height="3"/><path d="M22 12c0 4-3 7-9 7H2c0-3 1-5 3-5"/></svg>;return<svg {...common}><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><path d="M3.3 7L12 12l8.7-5M12 22V12"/></svg>;}

const TYPE_COLORS=["#5b9dff","#a78bfa","#fbbf24","#34d399","#fb923c","#f87171","#22d3ee","#f472b6","#60a5fa","#c084fc"];
function typeColor(t:string){let h=0;for(let i=0;i<t.length;i++)h=(h*31+t.charCodeAt(i))>>>0;return TYPE_COLORS[h%TYPE_COLORS.length];}

// ── Live data hook ────────────────────────────────────────────────
function useSbomData(natsClient:any){
  const kev7Map=useRef<Record<string,Kev7Row>>({});const enisaMap=useRef<Record<string,EnisaRow>>({});const epssMap=useRef<Record<string,EpssRow>>({});
  const epssQueried=useRef<Set<string>>(new Set());const epssBusy=useRef(false);const epssAgain=useRef(false); // re-ask once the running pass ends (R-115)
  // The CVEs EPSS answered without a row and is to be asked about again: when, how many times so far, and whether the next one is the last.
  const epssNoRow=useRef<Map<string,{at:number;times:number;last:boolean}>>(new Map());
  const kev7Queried=useRef<Set<string>>(new Set());const kev7Busy=useRef(false);
  const enisaQueried=useRef<Set<string>>(new Set());const enisaBusy=useRef(false);
  const kev7Again=useRef(false),enisaAgain=useRef(false); // re-ask once the running pass ends (T2223)
  // A feed whose read failed or timed out (with the setting on, its rows are the reference
  // organisation's, on another edge: platform REQ-005 D318 (7)) is *unavailable*, in words, never
  // empty: its CVEs are not marked asked, so they are asked again, every minute while it is down.
  const [feedDown,setFeedDown]=useState<Record<string,string>>({});
  const [feedRetry,setFeedRetry]=useState(0);
  // One timer at a time, cleared when the page unmounts (made per mount: StrictMode mounts twice).
  const retry=useRef<FeedRetry|null>(null);
  useEffect(()=>{const r=makeFeedRetry(()=>setFeedRetry(n=>n+1));retry.current=r;return()=>r.clear();},[]);
  const feedFailed=(k:string,why:string)=>{setFeedDown(d=>({...d,[k]:why}));retry.current?.schedule();};
  const feedAnswered=(k:string)=>setFeedDown(d=>{if(!(k in d))return d;const n={...d};delete n[k];return n;});
  const [kev7Lookup,setKev7Lookup]=useState<Record<string,Kev7Row>>({});
  const [enisaLookup,setEnisaLookup]=useState<Record<string,EnisaRow>>({});
  // "Checked" is separate from the lookup: a lookup stays empty when none of our CVEs is on the
  // list, which is a real answer (0 exploited), not "still loading". *Checked turns true once every
  // CVE in the current scans has been asked about; *Pass re-runs a check a newer scan interrupted.
  const [kev7Checked,setKev7Checked]=useState(false);const [kev7Pass,setKev7Pass]=useState(0);
  const [enisaChecked,setEnisaChecked]=useState(false);const [enisaPass,setEnisaPass]=useState(0);
  const [epssChecked,setEpssChecked]=useState(false);const [epssPass,setEpssPass]=useState(0);
  const [epssLookup,setEpssLookup]=useState<Record<string,EpssRow>>({});
  const [pkgs,setPkgs]=useState<PkgRow[]>([]);const [rels,setRels]=useState<RelRow[]>([]);const [metaByScan,setMetaByScan]=useState<Record<string,MetaRow>>({});const [vulns,setVulns]=useState<VulnRow[]>([]);
  const [scanNames,setScanNames]=useState<string[]>([]);const [connected,setConnected]=useState(false);
  // The seed ended (T2178): set only where it ends, never by the subscription; a failed seed leaves it false.
  const [seeded,setSeeded]=useState(false);const [updatedAt,setUpdatedAt]=useState(0);
  const [results,setAnalysers]=useState<AnalyserData>(EMPTY_AN);
  // The connector's own scan rows, read apart from the analysers so that a change shows at once (decision 0006).
  const [scanRows,setScanRows]=useState<Pick<AnalyserData,"scans"|"sbomScans">>({scans:{},sbomScans:{}});
  const analysers=useMemo<AnalyserData>(()=>({...results,...scanRows}),[results,scanRows]);
  // The sources that read "Scanning…" (srcKey), and those whose first scan is not all in yet: they are in no count.
  const [scanning,setScanning]=useState<Set<string>>(()=>new Set());const [arriving,setArriving]=useState<Record<string,MetaRow>>({});
  const beginNow=useRef<ScanState["begin"]>(()=>()=>{});const begin=useCallback<ScanState["begin"]>((k,sec)=>beginNow.current(k,sec),[]);
  const scanState=useMemo<ScanState>(()=>({scanning,begin}),[scanning,begin]);
  const rowsNow=useRef<(gone?:string)=>void>(()=>{});const reloadRows=useCallback((gone?:string)=>rowsNow.current(gone),[]);

  // Seed + stream. On open, seed the dashboard with the latest snapshot per repo via
  // a direct query (subscribe is live-only and can't show what already exists). Then
  // subscribe to the SBOM tables so new scan rows stream straight in; each repo's
  // snapshot is replaced as its new META row arrives.
  useEffect(()=>{
    const nc:any=natsClient; if(!nc?.queryData&&!nc?.subscribe) return;
    let mounted=true;let live=true;let unsub:any;const reads=newestRead();
    const mapRow=(raw:any,tagmap:Record<string,string>)=>{const o:any={};for(const k in raw){o[tagmap[k]||k]=raw[k];}return o;};
    const statusOf=(raw:any):AnStatus|null=>{const r=mapRow(raw,AN_STATUS_TAG);const sx=String(r.scan_xuid||"").trim(),an=String(r.analyser||"").trim();if(!sx||!an)return null;
      return{scan:"",scan_xuid:sx,source_url:String(r.source_url||""),analyser:an,status:String(r.status||"").trim(),words:String(r.words||""),commit:String(r.commit||""),rows_commit:String(r.rows_commit||"").trim(),rows_at:toNum(r.rows_at),models:toNum(r.models),findings:toNum(r.findings),packages:toNum(r.packages),at:rowTime(raw._system_ts)};};
    // Which sources read "Scanning…" (decision 0006): their newest scan row says so, this tab started one, or a
    // result's rows are still coming in: `waiting` (sources whose newest read is not whole) and `awaited` (srcKey
    // -> when its `ok` row was seen, until the sources were read after it). Set only when it changes.
    let runs:Record<string,AnStatus>={},outcomes:Record<string,AnStatus>={},scansRead=false;
    let metaAt:Record<string,number>={},waiting=new Set<string>();const awaited:Record<string,number>={};
    const showScanning=()=>{if(!live)return;const now=Date.now();
      const keys=scanningKeys({runs,outcomes,metaAt,started:startedScans(scanStore(),now),settling:[...Object.keys(awaited),...[...waiting].map(srcKey)],now});
      setScanning(p=>p.size===keys.size&&[...keys].every(k=>p.has(k))?p:keys);};
    beginNow.current=(key,sec)=>{const s={sx:outcomes[key]?.scan_xuid||"",at:metaAt[key]||0};
      return()=>{const now=Date.now();rememberStart(scanStore(),key,{...s,until:now+noResultAfterMs(sec)},now);showScanning();};};
    const scanReads=newestRead();let okTimer:any;
    const loadScans=()=>scanReads.run(async()=>{
      const q:any=await nc.queryData({tablespaceXUID:AN_STATUS_TS,queryType:"ast_rows",query:analyserRowsQuery(SCAN_ROW,true)});
      return ((q?.rows||[]) as any[]).map(statusOf).filter((x):x is AnStatus=>!!x);
    },rows=>{if(!live)return;
      // Newest first: the newest row says whether a scan runs, the newest outcome is what is shown of the last one.
      const run:typeof runs={},out:typeof outcomes={},done=rows.filter(x=>isOutcome(x.status)),now=Date.now();
      for(const x of rows){const k=srcKey(x.source_url);if(k&&!run[k])run[k]=x;}
      for(const x of done){const k=srcKey(x.source_url);if(k&&!out[k])out[k]=x;}
      let ok=false;
      for(const[k,x]of Object.entries(out))if(x.status==="ok"&&outcomes[k]?.scan_xuid!==x.scan_xuid){
        const startAt=rows.find(y=>y.status==="scanning"&&y.scan_xuid===x.scan_xuid)?.at??x.at;
        const shownAt=Math.max(0,...Object.entries(shown).filter(([su])=>srcKey(su)===k).map(([,y])=>y.at));
        if(okAwaits({opened:!scansRead,okAt:x.at,startAt,shownAt,now})){awaited[k]=now;ok=true;}}
      runs=run;outcomes=out;scansRead=true;
      setScanRows({scans:out,sbomScans:newestSbomScans(done)});showScanning();
      // Its rows are stored apart from the `ok` row: read them a moment later, without the reload's gap.
      if(ok){clearTimeout(okTimer);okTimer=setTimeout(()=>{void loadSbom(new Set());},SETTLE.okMs);}
    },e=>console.error("[sbom] scan rows load failed",e));
    // Analyser results: the latest status row per target + analyser, then exactly as many rows of
    // each result table as the newest status row with a rows_commit counted (as the meta row's counts do).
    const loadAnalysers=async()=>{
      try{
        if(!nc.queryData)return;
        // The scan rows come in their own query (loadScans): two are written every scan, so in the analysers'
        // window of 5,000 they would push out the rows of repositories whose analysers did not run again.
        const sr:any=await nc.queryData({tablespaceXUID:AN_STATUS_TS,queryType:"ast_rows",query:analyserRowsQuery(SCAN_ROW,false)});
        const latest:Record<string,AnStatus>={},counted:Record<string,AnStatus>={};
        for(const raw of (sr?.rows||[]) as any[]){
          const st=statusOf(raw);if(!st)continue;const sx=st.scan_xuid,an=st.analyser;
          // One entry per source and analyser: the connector gives every scan a new scan_xuid and
          // one target may be pointed at one repository after another (decision 0002).
          const k=(st.source_url.trim()||sx)+"|"+an;if(!latest[k])latest[k]=st;if(!counted[k]&&st.rows_commit)counted[k]=st;
        }
        // A source is known by its URL: the SBOM connector stamps every row with its target's
        // source_url (decision 0002), so no target list is read.
        const nameOf=(sx:string,url:string)=>String(url||"").trim()||sx;
        const status:Record<string,Record<string,AnStatus>>={};
        for(const st of Object.values(latest)){st.scan=nameOf(st.scan_xuid,st.source_url);for(const k of new Set([st.scan,st.source_url.trim()]))if(k){const per=(status[k]??={});if(!per[st.analyser])per[st.analyser]=st;}}
        // A source's newest result set: an analyser that did not run again (same commit) keeps the
        // rows of the scan that wrote them, under that scan's scan_xuid, so rows are read by
        // source_url and only the newest scan's are kept. The connector writes a run's results
        // before its closing status row, so while the status is queued that scan's rows are
        // skipped and the run before is shown.
        const qx=async(ts:string,tag:Record<string,string>,url:string,lim:number,skip:string)=>{
          if(lim<=0)return [] as any[];
          const rows=((((await nc.queryData({tablespaceXUID:ts,queryType:"ast_rows",query:{filter:{op:"=",field:"source_url",value:url},order_by:[{target:{field:"_system_ts"},direction:"DESC"}],limit:skip?5000:lim}}))?.rows)||[]) as any[]).filter(raw=>!skip||String(mapRow(raw,tag).scan_xuid||"")!==skip);
          const first=rows.length?String(mapRow(rows[0],tag).scan_xuid||""):"";
          return rows.filter(raw=>String(mapRow(raw,tag).scan_xuid||"")===first).slice(0,lim);
        };
        const out:AnalyserData={...EMPTY_AN,status,models:[],aiFindings:[],usage:[],ansibleDeps:[],ansibleFindings:[]};
        const fnd=(raw:any,tag:Record<string,string>,scan:string):AnFinding=>{const r=mapRow(raw,tag);return{scan,scan_xuid:String(r.scan_xuid||""),source_url:String(r.source_url||""),kind:String(r.kind||""),id:String(r.id||""),severity:String(r.severity||""),subject:String(r.subject||""),location:String(r.location||""),title:String(r.title||""),detail:String(r.detail||""),scanner:String(r.scanner||""),link:String(r.link||"")};};
        await Promise.all(Object.values(counted).map(async c=>{
          // A target whose analyser is now off shows no rows; its tab says it was not chosen.
          if(latest[(c.source_url.trim()||c.scan_xuid)+"|"+c.analyser]?.status==="off")return;
          const scan=nameOf(c.scan_xuid,c.source_url);
          const now=latest[(c.source_url.trim()||c.scan_xuid)+"|"+c.analyser];const skip=now?.status==="queued"?now.scan_xuid:"";
          if(c.analyser==="ai-models"){
            const [mr2,fr]=await Promise.all([qx(AI_MODELS_TS,AI_MODEL_TAG,c.source_url,c.models,skip),qx(AI_FINDINGS_TS,AI_FINDING_TAG,c.source_url,c.findings,skip)]);
            for(const raw of mr2){const r=mapRow(raw,AI_MODEL_TAG);const bom=pj(r.ai_bom,null);out.models.push({scan,scan_xuid:String(r.scan_xuid||""),source_url:String(r.source_url||""),model_id:String(r.model_id||""),name:String(r.name||""),revision:String(r.revision||""),licence:String(r.licence||""),task:String(r.task||""),datasets:pjList(r.datasets),completeness:toNum(r.completeness),missing:pjList(r.missing),found_in:pjList(r.found_in),ai_bom:bom&&typeof bom==="object"?bom:null});}
            for(const raw of fr)out.aiFindings.push(fnd(raw,AI_FINDING_TAG,scan));
          }else if(c.analyser==="python-usage"){
            for(const raw of await qx(PY_USAGE_TS,PY_USAGE_TAG,c.source_url,c.packages,skip)){const r=mapRow(raw,PY_USAGE_TAG);out.usage.push({scan,scan_xuid:String(r.scan_xuid||""),source_url:String(r.source_url||""),package_id:String(r.package_id||""),name:String(r.name||""),version:String(r.version||""),usage:String(r.usage||""),words:String(r.words||"")});}
          }else if(c.analyser==="ansible"){
            const [dr,fr]=await Promise.all([qx(ANSIBLE_DEPS_TS,ANSIBLE_DEP_TAG,c.source_url,c.packages,skip),qx(ANSIBLE_FINDINGS_TS,ANSIBLE_FINDING_TAG,c.source_url,c.findings,skip)]);
            for(const raw of dr){const r=mapRow(raw,ANSIBLE_DEP_TAG);out.ansibleDeps.push({scan,scan_xuid:String(r.scan_xuid||""),source_url:String(r.source_url||""),module:String(r.module||""),depends_on:String(r.depends_on||""),kind:String(r.kind||""),where:pjList(r.where)});}
            for(const raw of fr)out.ansibleFindings.push(fnd(raw,ANSIBLE_FINDING_TAG,scan));
          }
        }));
        if(live)setAnalysers(out);
      }catch(e){console.error("[sbom] analyser load failed",e);}
    };
    // Only the read asked last is shown (T2287, reads.run): readSbom reads, showSbom shows its answer.
    // A scan's four tables are stored apart, in any order: a source's read is shown once it is whole
    // (wholeRead, readShown); until then the last one shown stays, and it is read again (settle).
    type SrcRead={m:MetaRow;at:number;whole:boolean;pkgs:PkgRow[];rels:RelRow[];vulns:VulnRow[]};
    type SbomRead={meta:Record<string,MetaRow>;answered:boolean;src:Record<string,SrcRead>;began:number};
    const shown:Record<string,SrcRead>={};let opened:Record<string,number>|null=null;const since:Record<string,{at:number;t:number}>={};
    // again: a re-read of these sources; any other whose Metadata row is the one shown is not read again.
    const readSbom=async(again?:Set<string>):Promise<SbomRead>=>{
        const began=Date.now();
        const mr:any=await nc.queryData({tablespaceXUID:METADATA_TS,queryType:"ast_rows",query:{filter:null,order_by:[{target:{field:"_system_ts"},direction:"DESC"}],limit:5000}});
        const meta:Record<string,MetaRow>={},at:Record<string,number>={},prev:Record<string,number>={};
        for(const raw of ((mr?.rows||[]) as any[])){
          const m=mapRow(raw,META_TAG) as MetaRow;const stored=String(m.source_url||"");const su=stored.trim();
          // stored_urls: every form the rows of su were written in, for its Remove (R-017, T2043).
          if(!su)continue; if(meta[su]){prev[su]??=rowTime(raw._system_ts);meta[su].stored_urls=addForms(meta[su].stored_urls,stored);continue;} at[su]=rowTime(raw._system_ts);meta[su]={...m,source_url:su,stored_urls:stored};
        }
        const src:Record<string,SrcRead>={};
        // Every form the rows of su were written in (its Metadata rows' stored_urls), so rows stamped with surrounding spaces load too (R-017, T2048).
        const qy=async(ts:string,su:string,lim:number):Promise<any[]>=> lim>0 ? (((await nc.queryData({tablespaceXUID:ts,queryType:"ast_rows",query:{filter:formsFilter((meta[su].stored_urls||su).split("\n")),order_by:[{target:{field:"_system_ts"},direction:"DESC"}],limit:lim}}))?.rows)||[]) : [];
        await Promise.all(Object.keys(meta).map(async su=>{
          const m=meta[su];if(again&&!again.has(su)&&shown[su]?.at===at[su]){src[su]={...shown[su],m};return;}
          const nP=Math.max(0,parseInt(String(m.total_packages||"0"),10)||0);
          const nR=Math.max(0,parseInt(String(m.total_rels||"0"),10)||0);
          const nV=Math.max(0,parseInt(String(m.total_vulns||"0"),10)||0);
          const [pr,rr,vr]=await Promise.all([qy(PACKAGES_TS,su,nP),qy(RELATIONSHIPS_TS,su,nR),qy(VULN_TS,su,nV)]);
          src[su]={m,at:at[su],whole:wholeRead([{total:m.total_packages,rows:pr},{total:m.total_rels,rows:rr},{total:m.total_vulns,rows:vr}],prev[su]||0),
            pkgs:pr.map(raw=>{const o=mapRow(raw,PKG_TAG) as PkgRow;o.source_url=su;return o;}),
            rels:rr.map(raw=>{const o=mapRow(raw,REL_TAG) as RelRow;o.source_url=su;return o;}),
            vulns:vr.map(raw=>{const o=mapRow(raw,VULN_TAG) as VulnRow;o.source_url=su;if(!o.cve){const mc=(o.cve_urls||"").match(/CVE-\d{4}-\d+/i);const vid=(o.vulnerability_id||"").trim();o.cve=(mc?mc[0]:(/^CVE-\d{4}-\d+$/i.test(vid)?vid:"")).toUpperCase();}return o;})};
        }));
        return{meta,answered:Array.isArray(mr?.rows),src,began};
    };
    const showSbom=({meta,answered,src,began}:SbomRead)=>{
        if(!live)return;
        const repos=Object.keys(meta),now=Date.now();
        // An answered read with no rows clears the sources (the last one removed); no row list keeps them (R-011, T2287).
        const what=sourcesShown(answered,repos.length);
        if(what!=="keep"){
          for(const su of Object.keys(shown))if(!meta[su])delete shown[su];
          opened??=Object.fromEntries(repos.map(su=>[su,src[su].at]));
          metaAt={};waiting=new Set();
          for(const su of repos){const k=srcKey(su);metaAt[k]=Math.max(metaAt[k]||0,src[su].at);}
        }
        // The read that began after an `ok` row was stored ends its "Scanning…"; with no Metadata row yet, within the bound.
        for(const[k,t]of Object.entries(awaited))if(okRead({since:t,began,meta:!!metaAt[k],now}))delete awaited[k];
        if(what!=="keep"){
          const first:Record<string,MetaRow>={};
          for(const su of repos){const x=src[su],k=srcKey(su),fresh=now-x.at<SETTLE.youngMs||opened![su]!==x.at;
            if(since[su]?.at!==x.at)since[su]={at:x.at,t:now};
            const waitedMs=now-since[su].t,last=!!shown[su];
            // A new scan's rows and its row on Sources change in one step (heldForRow).
            const held=shown[su]?.at!==x.at&&heldForRow({runAt:scanRunning(runs[k],now)?runs[k].at:0,awaited:k in awaited,fresh,metaAt:x.at,waitedMs});
            const show=held?(last?"last":"none"):readShown({whole:x.whole,fresh,waitedMs,last});
            if(show==="new")shown[su]=x;else{waiting.add(su);if(show==="none")first[su]=x.m;else shown[su]={...shown[su],m:{...shown[su].m,stored_urls:x.m.stored_urls||su}};}
          }
          setArriving(first);
        }
        const have=repos.filter(su=>shown[su]);
        if(what==="clear"){setPkgs([]);setRels([]);setVulns([]);setMetaByScan({});setScanNames([]);}
        if(what==="show"){
          setPkgs(have.flatMap(su=>shown[su].pkgs));setRels(have.flatMap(su=>shown[su].rels));setVulns(have.flatMap(su=>shown[su].vulns));
          setMetaByScan(Object.fromEntries(have.map(su=>[su,{...shown[su].m,partial:shown[su].whole?"":"yes"}])));
          setScanNames(have.filter(s=>s!=="__unknown__").sort());
          setUpdatedAt(now);
        }
        setConnected(true);setSeeded(true);showScanning();settle();
    };
    let settleTimer:any;
    const settle=()=>{clearTimeout(settleTimer);const now=Date.now();
      const due=[...waiting].some(su=>now-(since[su]?.t??0)<SETTLE.forMs+SETTLE.gapMs)||Object.keys(awaited).length>0;
      if(due)settleTimer=setTimeout(()=>{if(!mounted)return;if(waiting.size)void loadScans();void loadSbom(new Set(waiting));},SETTLE.gapMs);};
    const loadSbom=(again?:Set<string>)=>reads.run(()=>readSbom(again),showSbom,(e,newest)=>{console.error("[sbom] seed load failed",e);
      for(const[k,t]of Object.entries(awaited))if(Date.now()-t>=SETTLE.forMs)delete awaited[k];
      showScanning();if(newest)settle();});
    // The scan rows first: a source's new rows wait for its row on Sources (heldForRow), so that is read before them.
    const loadAll=()=>Promise.all([loadScans().catch(()=>{}).then(()=>loadSbom()),loadAnalysers()]);
    // A Remove's re-read, at once (T2287); when it fails and is still the newest read, the reload reads again
    // (no newer row is coming for the live signal or the poll). After a refused hand-added delete it reads
    // again until the removed SBOM's rows are gone, bounded, stopping at any later read (readUntilGone, T2300).
    rowsNow.current=(gone?:string)=>{void reads.run(newest=>gone?readUntilGone(readSbom,r=>Object.keys(r.meta),gone,newest):readSbom(),showSbom,(e,newest)=>{console.error("[sbom] seed load failed",e);if(newest)scheduleReload();});};
    // The tag stream carries individual field updates with no reliable row boundary:
    // its key tag is pkg_id, which repeats across consecutive rows (one package has
    // many vulns), so an unchanged value is not re-sent and rows silently merge —
    // that is what produced "nkeys.js @15.5.20" and CVE rows wearing another
    // advisory's description and fix. Rows are therefore no longer reassembled from
    // the stream. The subscription is only a "something changed" signal; loadAll()
    // re-reads whole rows, where fields cannot cross records.
    let reloadTimer:any;let reloading=false;let reloadAgain=false;let lastReload=0;
    const MIN_RELOAD_GAP=15000;
    const scheduleReload=()=>{
      clearTimeout(reloadTimer);
      reloadTimer=setTimeout(async()=>{
        if(!mounted)return;
        if(reloading){reloadAgain=true;return;}
        const since=Date.now()-lastReload;
        if(since<MIN_RELOAD_GAP){reloadTimer=setTimeout(()=>scheduleReload(),MIN_RELOAD_GAP-since);return;}
        reloading=true;lastReload=Date.now();
        try{await loadAll();}catch(e){console.warn("[sbom] reload failed",e);}
        finally{reloading=false;}
        if(reloadAgain){reloadAgain=false;scheduleReload();}
      },600);
    };
    // Fallback for the live signal. subscribe() asks the edge to start
    // publishing with tagspace_watch_tablespaces on the TagSpace node's own
    // subject, which an app session may not publish on (REQ-005 D67/D96) — so in
    // an app the live frames may never start and the page would not notice a
    // finished scan or a new upload. Poll the newest row of the tables that
    // signal "something changed" (one small AST query each) and reload as the
    // live path would. Harmless when live frames do arrive: reloads are
    // debounced and gapped (MIN_RELOAD_GAP).
    const POLL_MS=10000;const lastSeen:Record<string,string>={};
    const newest=async(ts:string):Promise<string>=>{try{const r:any=await natsClient.queryData({tablespaceXUID:ts,queryType:"ast_rows",query:{filter:null,order_by:[{target:{field:"_system_ts"},direction:"DESC"}],limit:1}});const row=(r?.rows||[])[0];return row?String(row._system_ts??row.timestamp??""):"";}catch{return "";}};
    const poll=async()=>{
      if(!mounted||!natsClient?.queryData)return;
      for(const ts of [METADATA_TS,AN_STATUS_TS]){
        const v=await newest(ts);if(!mounted)return;
        const prev=lastSeen[ts];lastSeen[ts]=v;
        if(prev===undefined||v===""||v===prev)continue;
        if(ts===AN_STATUS_TS)void loadScans(); // the scan rows alone, at once (decision 0006)
        scheduleReload();
      }
    };
    let scansTimer:any;const soonScans=()=>{clearTimeout(scansTimer);scansTimer=setTimeout(()=>{if(mounted)void loadScans();},1000);};
    // A time limit passes with no new row, so "Scanning…" is asked again every five seconds.
    const limitTimer=setInterval(showScanning,5000);
    poll();const pollTimer=setInterval(poll,POLL_MS);
    loadAll();
    (async()=>{
      try{
        if(nc.subscribe){
          unsub=await natsClient.subscribe(
            [PACKAGES_TS,RELATIONSHIPS_TS,METADATA_TS,VULN_TS,AN_STATUS_TS],
            (updates:any[])=>{
              if(!mounted)return;
              for(const u of updates){
                const ts=u.tablespaceXUID||u.tableSpaceXUID||u.tablespace_xuid||u.tablespace;
                const tag=u.tagXUID;const val=String(u.value??"");
                // Package/relationship/vuln rows stream continuously while a scan runs, and the
                // socket also carries platform heartbeat. Reloading on those meant a full
                // re-query on nearly every frame. The META row is written when a scan
                // finishes, so it is the only honest "new data is ready" signal.
                if(ts===PACKAGES_TS||ts===RELATIONSHIPS_TS||ts===VULN_TS){/* mid-scan; wait for META */}
                // An analyser status row is written when a run is queued and when it ends.
                else if(ts===METADATA_TS||ts===AN_STATUS_TS){if(ts===AN_STATUS_TS)soonScans();scheduleReload();}
              }
              // Rows are not assembled in the browser: loadAll() owns all state,
              // and the intel bootstraps set their own lookups directly.
            }
          );
          if(mounted)setConnected(true);
        }
      }catch(e){console.error("subscribe failed",e);}
    })();
    return()=>{live=false;mounted=false;clearInterval(pollTimer);clearInterval(limitTimer);clearTimeout(scansTimer);clearTimeout(okTimer);clearTimeout(settleTimer);clearTimeout(reloadTimer);try{unsub?.();}catch{}};
  },[natsClient]);

  // We pull only the CVEs in our scans via the confirmed IN filter (see runQuery below).
  useEffect(()=>{
    if(!natsClient?.queryData||epssBusy.current)return;
    // Syft reports vulns by GHSA id (vulnerability_id), NOT CVE — the CVE lives embedded in the
    // cve_urls field (NVD links like .../CVE-2026-34519). EPSS is keyed by CVE, so querying EPSS
    // with GHSA ids matches nothing (the "0 matched" bug). We extract CVE ids from cve_urls, query
    // EPSS by those, then index each score under BOTH the CVE and the originating GHSA id so the
    // existing epssLookup[vulnerability_id] render lookups resolve with no other changes.
    const CVE_RE=/CVE-\d{4}-\d+/gi;
    const cvesOf=(v:VulnRow):string[]=>{const out=new Set<string>();const s=v.cve_urls||"";let m:RegExpExecArray|null;CVE_RE.lastIndex=0;while((m=CVE_RE.exec(s)))out.add(m[0].toUpperCase());const vid=(v.vulnerability_id||"").trim().toUpperCase();if(/^CVE-\d{4}-\d+$/.test(vid))out.add(vid);return[...out];};
    const cveToVulnIds=new Map<string,Set<string>>();const want:string[]=[];const seen=new Set<string>();
    // Answered without a row: due again a minute after that answer, whatever runs this pass (59 s: the timer's own minute counts).
    const due=(cve:string)=>{const n=epssNoRow.current.get(cve);return!!n&&Date.now()-n.at>=59_000;};
    for(const v of vulns){const vid=(v.vulnerability_id||"").trim().toUpperCase();for(const cve of cvesOf(v)){if(!cveToVulnIds.has(cve))cveToVulnIds.set(cve,new Set());if(vid)cveToVulnIds.get(cve)!.add(vid);if(!seen.has(cve)){seen.add(cve);if(!epssQueried.current.has(cve)||due(cve))want.push(cve);}}}
    const waiting=()=>[...seen].filter(c=>epssNoRow.current.has(c));
    const firstRepeatDone=()=>waiting().every(c=>epssNoRow.current.get(c)!.times>1);
    if(want.length===0){if(waiting().length>0)retry.current?.schedule();setEpssChecked(vulns.length>0&&firstRepeatDone());return;}
    // Not checked until every CVE was answered, and one answered without a row was asked again; the later repeats leave it as it is.
    if(want.some(c=>(epssNoRow.current.get(c)?.times??0)<2))setEpssChecked(false);
    let cancelled=false;epssBusy.current=true;
    // Confirmed AstFilter IN shape (code-traced against reader.ASTFilter / astquery.ASTFilter):
    //   { op:"in", field:"cve", value:[...] }
    // The CVE list goes under the SINGULAR `value` — the decode struct has `Value interface{}`
    // and NO `values` field, so a `values` array is silently dropped → Value nil → the builder
    // rewrites `=` to `cve IS NULL` → 0 rows (that was the original bug). A JSON array under
    // `value` decodes to []interface{} and the `in` branch renders `cve IN ('CVE-1',...)`.
    // `field` is the column NAME "cve", not its xuid. Empty array → IN tuple() → constant-false,
    // no full scan. The tuple is small (few hundred CVEs ≈ a few KB), well under NATS's 1MB limit,
    // so one request usually suffices; CHUNK=200 is only a defensive margin.
    const runQuery=async(ids:string[])=>{
      const filter={op:"in",field:"cve",value:ids};
      const res=await natsClient.queryData({tablespaceXUID:EPSS_TS,queryType:"ast_rows",query:{filter,limit:ids.length}});
      return (res?.rows||[]) as any[];
    };
    const cveOf=(r:any)=>String(r?.cve??r?.[EPSS_CVE_TAG]??r?.cve_id??"").trim().toUpperCase();
    const scoreOf=(r:any)=>String(r?.epss??r?.[EPSS_SCORE_TAG]??r?.epss_score??"");
    const pctOf=(r:any)=>String(r?.percentile??r?.[EPSS_PCT_TAG]??"");
    (async()=>{
      let pass={failed:true,cancelled:false};
      try{
        pass=await runFeedPass({want,query:runQuery,asked:epssQueried.current,cancelled:()=>cancelled,answered:()=>feedAnswered("epss"),
          failed:why=>{console.warn("[EPSS] chunk query failed",why);feedFailed("epss",why);},
          take:(rows,chunkSet)=>{let added=0;
            for(const r of rows){
              const cve=cveOf(r);if(!cve||!chunkSet.has(cve))continue;
              const row={cve_id:cve,epss_score:scoreOf(r),percentile:pctOf(r)} as EpssRow;
              epssMap.current[cve]=row;added++;
              const vids=cveToVulnIds.get(cve);if(vids)for(const vid of vids)epssMap.current[vid]=row; // also index under GHSA id(s) for render lookups
            }
            // Shown even when newer findings interrupted the pass: its CVEs count as asked, so no later pass reads them again.
            if(added>0)setEpssLookup({...epssMap.current});
            // The daily fetch empties the table before it fills it: a CVE answered without a row is asked again at the
            // minute's retry, every minute while EPSS has given no row at all, else once more (ThreatIntelFeed.md).
            const none=Object.keys(epssMap.current).length===0;
            for(const cve of chunkSet){
              const before=epssNoRow.current.get(cve);
              if(epssMap.current[cve]||before?.last)epssNoRow.current.delete(cve);
              else epssNoRow.current.set(cve,{at:Date.now(),times:(before?.times??0)+1,last:!none});
            }}});
      }catch(e){console.error("[EPSS] query-by-CVE failed",e);}
      finally{
        epssBusy.current=false;
        // Interrupted (newer scan data, or a retry it overtook): run again for the CVEs not asked yet, as CISA and ENISA do.
        if(epssAgain.current){epssAgain.current=false;epssQueried.current.clear();epssNoRow.current.clear();setEpssPass(p=>p+1);}
        else if(pass.cancelled||cancelled)setEpssPass(p=>p+1);else if(!pass.failed){setEpssChecked(firstRepeatDone());if(waiting().length>0)retry.current?.schedule();}
      }
    })();
    return()=>{cancelled=true;};
  },[natsClient,vulns,epssPass,feedRetry]);

  // ── CISA KEV query-by-CVE bootstrap (table "CISA first") ─────────
  // Same pattern as EPSS: KEV is a small curated catalog (~1,629 rows) keyed by CVE.
  // We never subscribe/bulk-fetch it; we look up only our scan CVEs and index each hit
  // under both the CVE and the originating GHSA id so kev7Lookup[*] render calls resolve.
  useEffect(()=>{
    if(!natsClient?.queryData||kev7Busy.current)return;
    // Identical CVE source to the EPSS bootstrap: extract ALL CVEs from cve_urls (not just the
    // single canonical v.cve), so CISA queries the exact same CVE set EPSS does — otherwise a KEV
    // CVE that isn't the first one listed in cve_urls would be matched by EPSS but missed by CISA.
    const CVE_RE=/CVE-\d{4}-\d+/gi;
    const cvesOf=(v:VulnRow):string[]=>{const out=new Set<string>();const s=v.cve_urls||"";let m:RegExpExecArray|null;CVE_RE.lastIndex=0;while((m=CVE_RE.exec(s)))out.add(m[0].toUpperCase());const vid=(v.vulnerability_id||"").trim().toUpperCase();if(/^CVE-\d{4}-\d+$/.test(vid))out.add(vid);return[...out];};
    const cveToVulnIds=new Map<string,Set<string>>();const want:string[]=[];const seen=new Set<string>();
    for(const v of vulns){const vid=(v.vulnerability_id||"").trim().toUpperCase();for(const cve of cvesOf(v)){if(!cveToVulnIds.has(cve))cveToVulnIds.set(cve,new Set());if(vid)cveToVulnIds.get(cve)!.add(vid);if(!seen.has(cve)){seen.add(cve);if(!kev7Queried.current.has(cve))want.push(cve);}}}
    if(want.length===0){setKev7Checked(vulns.length>0);return;}
    setKev7Checked(false);
    let cancelled=false;kev7Busy.current=true;
    const runQuery=async(ids:string[])=>{const filter={op:"in",field:KEV7_CVE_TAG,value:ids};const res=await natsClient.queryData({tablespaceXUID:KEV7_TS,queryType:"ast_rows",query:{filter,limit:ids.length}});return (res?.rows||[]) as any[];};
    const cveOf=(r:any)=>String(r?.cveID??r?.[KEV7_CVE_TAG]??r?.cve_id??"").trim().toUpperCase();
    const fld=(r:any,name:string,xuid:string)=>String(r?.[name]??r?.[xuid]??"");
    (async()=>{
      let pass={failed:true,cancelled:false};
      try{
        pass=await runFeedPass({want,query:runQuery,asked:kev7Queried.current,cancelled:()=>cancelled,answered:()=>feedAnswered("kev"),
          failed:why=>{console.warn("[CISA] chunk query failed",why);feedFailed("kev",why);},
          take:(rows,chunkSet)=>{let added=0;
            for(const r of rows){
              const cve=cveOf(r);if(!cve||!chunkSet.has(cve))continue;
              const row={cve_id:cve,vendor:fld(r,"vendorProject",KEV7_VENDOR_TAG),product:fld(r,"product",KEV7_PROD_TAG),date_added:fld(r,"dateAdded",KEV7_DATE_TAG),due_date:fld(r,"dueDate",KEV7_DUE_TAG)} as Kev7Row;
              kev7Map.current[cve]=row;added++;
              const vids=cveToVulnIds.get(cve);if(vids)for(const vid of vids)kev7Map.current[vid]=row; // also index under GHSA id(s)
            }
            // Shown even when newer findings interrupted the pass: its CVEs count as asked, so no later pass reads them again.
            if(added>0)setKev7Lookup({...kev7Map.current});}});
      }catch(e){console.error("[CISA] KEV query-by-CVE failed",e);}
      finally{
        kev7Busy.current=false;
        // Interrupted by newer scan data: the effect for that data was skipped while we were busy,
        // so run the check again for the CVEs not asked about yet. Otherwise every CVE is checked.
        if(kev7Again.current){kev7Again.current=false;kev7Queried.current.clear();setKev7Pass(p=>p+1);}
        else if(pass.cancelled||cancelled)setKev7Pass(p=>p+1);else if(!pass.failed)setKev7Checked(true);
      }
    })();
    return()=>{cancelled=true;};
  },[natsClient,vulns,kev7Pass,feedRetry]);

  // ── ENISA KEV query-by-CVE bootstrap (table "ENISA KEV" — EUVD exploited) ─────────
  // Same pattern as CISA/EPSS: query by CVE, index each hit under both the CVE and the
  // originating GHSA id so enisaLookup[*] render lookups resolve. Reads result fields by
  // column NAME (cve_id/euvd_id/base_score/epss/exploited_since/date_updated).
  useEffect(()=>{
    if(!natsClient?.queryData||enisaBusy.current)return;
    const CVE_RE=/CVE-\d{4}-\d+/gi;
    const cvesOf=(v:VulnRow):string[]=>{const out=new Set<string>();const s=v.cve_urls||"";let m:RegExpExecArray|null;CVE_RE.lastIndex=0;while((m=CVE_RE.exec(s)))out.add(m[0].toUpperCase());const vid=(v.vulnerability_id||"").trim().toUpperCase();if(/^CVE-\d{4}-\d+$/.test(vid))out.add(vid);return[...out];};
    const cveToVulnIds=new Map<string,Set<string>>();const want:string[]=[];const seen=new Set<string>();
    for(const v of vulns){const vid=(v.vulnerability_id||"").trim().toUpperCase();for(const cve of cvesOf(v)){if(!cveToVulnIds.has(cve))cveToVulnIds.set(cve,new Set());if(vid)cveToVulnIds.get(cve)!.add(vid);if(!seen.has(cve)){seen.add(cve);if(!enisaQueried.current.has(cve))want.push(cve);}}}
    if(want.length===0){setEnisaChecked(vulns.length>0);return;}
    setEnisaChecked(false);
    let cancelled=false;enisaBusy.current=true;
    const runQuery=async(ids:string[])=>{const filter={op:"in",field:"cve_id",value:ids};const res=await natsClient.queryData({tablespaceXUID:ENISA_TS,queryType:"ast_rows",query:{filter,limit:ids.length}});return (res?.rows||[]) as any[];};
    const cveOf=(r:any)=>String(r?.cve_id??"").trim().toUpperCase();
    const fld=(r:any,name:string)=>String(r?.[name]??"");
    (async()=>{
      let pass={failed:true,cancelled:false};
      try{
        pass=await runFeedPass({want,query:runQuery,asked:enisaQueried.current,cancelled:()=>cancelled,answered:()=>feedAnswered("enisa"),
          failed:why=>{console.warn("[ENISA] chunk query failed",why);feedFailed("enisa",why);},
          take:(rows,chunkSet)=>{let added=0;
            for(const r of rows){
              const cve=cveOf(r);if(!cve||!chunkSet.has(cve))continue;
              const row={cve_id:cve,euvd_id:fld(r,"euvd_id"),base_score:fld(r,"base_score"),epss:fld(r,"epss"),exploited_since:fld(r,"exploited_since"),date_updated:fld(r,"date_updated")} as EnisaRow;
              enisaMap.current[cve]=row;added++;
              const vids=cveToVulnIds.get(cve);if(vids)for(const vid of vids)enisaMap.current[vid]=row; // also index under GHSA id(s)
            }
            // Shown even when newer findings interrupted the pass: its CVEs count as asked, so no later pass reads them again.
            if(added>0)setEnisaLookup({...enisaMap.current});}});
      }catch(e){console.error("[ENISA] KEV query-by-CVE failed",e);}
      finally{
        enisaBusy.current=false;
        // Same as CISA above: re-run after an interruption, else every CVE is checked.
        if(enisaAgain.current){enisaAgain.current=false;enisaQueried.current.clear();setEnisaPass(p=>p+1);}
        else if(pass.cancelled||cancelled)setEnisaPass(p=>p+1);else if(!pass.failed)setEnisaChecked(true);
      }
    })();
    return()=>{cancelled=true;};
  },[natsClient,vulns,enisaPass,feedRetry]);

  // Ask every CVE again once an empty feed's first rows landed (T2223): its pass asked an empty list.
  // Unchecked at once (no frame with the empty list's answers); a pass already running asks again when it ends.
  // EPSS also forgets which CVEs it answered without a row, so its two asks run against the filled table (R-115).
  const reask=useCallback((k:"epss"|"kev"|"enisa")=>{
    const f={epss:{check:setEpssChecked,busy:epssBusy,again:epssAgain,asked:epssQueried,pass:setEpssPass},
      kev:{check:setKev7Checked,busy:kev7Busy,again:kev7Again,asked:kev7Queried,pass:setKev7Pass},
      enisa:{check:setEnisaChecked,busy:enisaBusy,again:enisaAgain,asked:enisaQueried,pass:setEnisaPass}}[k];
    f.check(false);
    if(f.busy.current)f.again.current=true;else{f.asked.current.clear();if(k==="epss")epssNoRow.current.clear();f.pass(p=>p+1);}},[]);
  return{pkgs,rels,metaByScan,vulns,scanNames,connected,seeded,updatedAt,kev7Lookup,enisaLookup,epssLookup,kev7Checked,enisaChecked,epssChecked,analysers,feedDown,reask,reloadRows,scanState,arriving};
}

type SevCounts=Partial<Record<SevKey,number>>;

function SevBadges({counts,compact,unmatched}:{counts:SevCounts;compact?:boolean;unmatched?:string}){
  const items=SEV_ORDER.filter(k=>(counts[k]||0)>0);
  if(items.length===0&&unmatched)return<span data-testid="sev-not-matched" title={unmatched} style={{background:C.surface2,color:C.ts,fontSize:compact?10:11,fontWeight:500,padding:compact?"2px 6px":"3px 8px",borderRadius:5}}>not matched</span>;
  if(items.length===0)return<span style={{background:"rgba(52,211,153,0.12)",color:"#6ee7b7",fontSize:compact?10:11,fontWeight:500,padding:compact?"2px 6px":"3px 8px",borderRadius:5,display:"inline-flex",alignItems:"center",gap:4}}><svg width={compact?11:12} height={compact?11:12} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M9 12l2 2 4-4M20.6 7.6a10 10 0 1 1-17.2 0"/><path d="M12 22V12"/></svg>clean</span>;
  return<>{items.map(k=>{const s=SEV_STYLE[k];return<span key={k} style={{background:s.fill,color:s.text,fontSize:compact?10:11,fontWeight:500,padding:compact?"2px 6px":"3px 8px",borderRadius:5}}>{counts[k]} {s.label}</span>;})}</>;
}

const btnSmall:React.CSSProperties={fontSize:12,padding:"7px 12px",border:`1px solid ${C.bd}`,borderRadius:7,background:C.surface,color:C.ts,cursor:"pointer",fontWeight:500};

// ── Charts ────────────────────────────────────────────────────────
function MiniDonut({data}:{data:{label:string;value:number;color:string}[]}){
  const total=data.reduce((a,d)=>a+d.value,0);
  if(total===0)return<div style={{width:120,height:120,borderRadius:"50%",background:C.surface3,display:"flex",alignItems:"center",justifyContent:"center",color:C.tt,fontSize:12,animation:"pulse 1.2s ease infinite"}}>loading…</div>;
  let cumAngle=-90;const cx=60,cy=60,r=48,ir=30;
  const arcs=data.map(d=>{const angle=(d.value/total)*360;const startA=cumAngle*Math.PI/180;const endA=(cumAngle+angle)*Math.PI/180;cumAngle+=angle;const x1=cx+r*Math.cos(startA),y1=cy+r*Math.sin(startA),x2=cx+r*Math.cos(endA),y2=cy+r*Math.sin(endA),xi1=cx+ir*Math.cos(startA),yi1=cy+ir*Math.sin(startA),xi2=cx+ir*Math.cos(endA),yi2=cy+ir*Math.sin(endA);const lg=angle>180?1:0;return{...d,path:`M${x1},${y1} A${r},${r} 0 ${lg} 1 ${x2},${y2} L${xi2},${yi2} A${ir},${ir} 0 ${lg} 0 ${xi1},${yi1} Z`};});
  return<svg width="120" height="120" viewBox="0 0 120 120">{arcs.map((a,i)=><path key={i} d={a.path} fill={a.color} opacity={0.95} style={{filter:`drop-shadow(0 0 4px ${a.color}aa)`}}/>)}<circle cx="60" cy="60" r="28" fill={C.surface}/><text x="60" y="56" textAnchor="middle" fill={C.tp} fontSize="14" fontWeight="600">{total}</text><text x="60" y="70" textAnchor="middle" fill={C.tt} fontSize="9">total</text></svg>;
}

function MiniBar({bars,loading}:{bars:{label:string;value:number;color:string}[];loading?:boolean}){
  const max=Math.max(...bars.map(b=>b.value),1);
  if(loading||bars.length===0)return<div style={{display:"flex",flexDirection:"column",gap:10}}>{[80,60,45,30,20].map((w,i)=><div key={i} style={{display:"flex",alignItems:"center",gap:10}}><div style={{width:80,height:10,borderRadius:3,background:"rgba(148,163,184,0.1)",animation:"pulse 1.2s ease infinite"}}/><div style={{flex:1,height:8,borderRadius:4,background:"rgba(148,163,184,0.08)",overflow:"hidden"}}><div style={{height:"100%",width:`${w}%`,background:"rgba(148,163,184,0.12)",borderRadius:4}}/></div></div>)}</div>;
  return<div style={{display:"flex",flexDirection:"column",gap:8,width:"100%"}}>{bars.map((b,i)=><div key={i} style={{display:"flex",alignItems:"center",gap:10}}><div style={{width:80,fontSize:11,color:C.ts,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap",flexShrink:0}}>{b.label}</div><div style={{flex:1,height:8,background:C.surface3,borderRadius:4,overflow:"hidden"}}><div style={{height:"100%",width:`${(b.value/max)*100}%`,background:b.color,borderRadius:4,transition:"width 0.4s"}}/></div><div style={{width:36,fontSize:11,color:C.ts,textAlign:"right",fontVariantNumeric:"tabular-nums",flexShrink:0}}>{b.value}</div></div>)}</div>;
}

// ── Vulns by Repo stacked bar ─────────────────────────────────────
// Top 5 sources by findings, as one gradient area across the sources. Sources are repos AND
// uploaded SBOMs (the header's "N sources" counts both). With only one source the area is drawn
// flat across the full width — a single point would give an area with no width, and nothing shows.
function VulnsByRepoChart({scanNames,vulns,pkgs,loading,metaByScan,emptyWords}:{scanNames:string[];vulns:VulnRow[];pkgs:PkgRow[];loading:boolean;metaByScan:Record<string,MetaRow>;emptyWords?:string}){
  const pkgIdToScan=useMemo(()=>{const m:Record<string,string>={};for(const p of pkgs)if(p.pkg_id&&p.source_url)m[p.pkg_id]=p.source_url;return m;},[pkgs]);
  const nameOf=sourceName;
  // A source whose vulnerabilities are not matched has no number to draw: it is left out, never drawn as 0 (R-113).
  const unmatched=useMemo(()=>{const u=new Set<string>();for(const[s,m]of Object.entries(metaByScan))if(notMatchedWords(m.vuln_status)){u.add(s);if(m.source_url)u.add(m.source_url);}return u;},[metaByScan]);
  const repoData=useMemo(()=>{
    const sev:Record<string,SevCounts>={};
    for(const v of vulns){const s=v.source_url||pkgIdToScan[v.pkg_id||""];if(!s)continue;if(!sev[s])sev[s]={};const k=sevOf(v);sev[s][k]=(sev[s][k]||0)+1;}
    // Every source that has findings, plus scanned repos with none (they still count as sources).
    const sources=new Set<string>([...scanNames,...Object.keys(sev)]);
    return [...sources].filter(s=>!unmatched.has(s)).map(s=>({name:nameOf(s),sev:sev[s]||{},total:Object.values(sev[s]||{}).reduce((a,b)=>a+(b||0),0)})).sort((a,b)=>b.total-a.total).slice(0,5);
  },[scanNames,vulns,pkgIdToScan,nameOf,unmatched]);
  if(loading)return<div style={{height:160,borderRadius:8,background:"rgba(148,163,184,0.08)",animation:"pulse 1.2s ease infinite"}}/>;
  if(repoData.length===0)return<div style={{height:160,display:"flex",alignItems:"center",justifyContent:"center",color:C.tt,fontSize:12}}>{emptyWords||"no scan data yet"}</div>;
  const maxTotal=Math.max(...repoData.map(r=>r.total),1);
  const W=500,H=128,top=16,bot=6,n=repoData.length;
  const xs=(i:number)=>n<=1?W/2:i*(W/(n-1));
  const ys=(v:number)=>top+(1-v/maxTotal)*(H-top-bot);
  // One source: the same height at both edges, so the area spans the chart.
  const pts:[number,number][]=n===1?[[0,ys(repoData[0].total)],[W,ys(repoData[0].total)]]:repoData.map((r,i)=>[xs(i),ys(r.total)] as [number,number]);
  const base=H-bot;
  const line=pts.map((p,i)=>`${i?"L":"M"}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(" ");
  const area=`${line} L${pts[pts.length-1][0].toFixed(1)},${base} L${pts[0][0].toFixed(1)},${base} Z`;
  return(
    <div style={{display:"flex",flexDirection:"column",gap:6}}>
      <svg viewBox={`0 0 ${W} ${H}`} width="100%" height={H} preserveAspectRatio="none" style={{display:"block",overflow:"visible"}}>
        <defs>
          <linearGradient id="vrepoGrad" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0%" stopColor="#7c5cff"/><stop offset="55%" stopColor="#d946ef"/><stop offset="100%" stopColor="#ff4d6d"/>
          </linearGradient>
        </defs>
        <path d={area} fill="url(#vrepoGrad)" opacity="0.82"/>
        <path d={line} fill="none" stroke="url(#vrepoGrad)" strokeWidth="2.5" vectorEffect="non-scaling-stroke" style={{filter:"drop-shadow(0 0 6px #d946ef)"}}/>
      </svg>
      <div style={{display:"flex"}}>
        {repoData.map((r,i)=>(
          <div key={i} style={{flex:1,textAlign:n===1?"left":i===0?"left":i===n-1?"right":"center",minWidth:0,padding:"0 2px"}}>
            <div style={{fontSize:13,fontWeight:700,color:C.tp,fontVariantNumeric:"tabular-nums"}}>{r.total}</div>
            <div style={{fontSize:10,color:C.ts,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}} title={r.name}>{r.name}</div>
          </div>
        ))}
      </div>
    </div>
  );
}

// ── Threat Intel Coverage (expanded) ─────────────────────────────
function ThreatIntelPanel({vulns,vulnCveIds,kev7Lookup,enisaLookup,epssLookup,kev7Loading,enisaLoading,epssLoading,exploitedLoading,partial}:{
  vulns:VulnRow[];vulnCveIds:Set<string>;partial?:string;
  kev7Lookup:Record<string,Kev7Row>;enisaLookup:Record<string,EnisaRow>;epssLookup:Record<string,EpssRow>;
  kev7Loading:boolean;enisaLoading:boolean;epssLoading:boolean;exploitedLoading:boolean;
}){
  const totalCves=vulnCveIds.size;

  // Coverage counts
  const kevMatchIds=useMemo(()=>new Set([...vulnCveIds].filter(id=>kev7Lookup[id])),[vulnCveIds,kev7Lookup]);
  const enisaMatchIds=useMemo(()=>new Set([...vulnCveIds].filter(id=>enisaLookup[id])),[vulnCveIds,enisaLookup]);
  const epssMatchIds=useMemo(()=>new Set([...vulnCveIds].filter(id=>epssLookup[id])),[vulnCveIds,epssLookup]);
  const overlapIds=useMemo(()=>new Set([...kevMatchIds].filter(id=>enisaMatchIds.has(id))),[kevMatchIds,enisaMatchIds]);
  const exploitedIds=useMemo(()=>new Set([...vulnCveIds].filter(id=>kev7Lookup[id]||enisaLookup[id])),[vulnCveIds,kev7Lookup,enisaLookup]);

  // EPSS distribution across our CVEs
  const epssDist=useMemo(()=>{
    let low=0,mid=0,high=0,none=0;
    for(const id of vulnCveIds){
      const ep=epssLookup[id];const en=enisaLookup[id];
      const score=ep?.epss_score||en?.epss;
      if(!score){none++;continue;}
      const p=parseFloat(score);
      if(p>=0.5)high++;else if(p>=0.1)mid++;else low++;
    }
    return{low,mid,high,none};
  },[vulnCveIds,epssLookup,enisaLookup]);

  // Top 5 exploited CVEs in our scans (by severity then EPSS)
  const topExploited=useMemo(()=>{
    const sevOrder:Record<SevKey,number>={critical:0,high:1,medium:2,low:3,negligible:4,unknown:5};
    // Every CVE behind a row (cvesFrom, R-107, T2302), the same CVEs vulnCveIds counts.
    return vulns
      .reduce((acc,v)=>{
        for(const cid of cvesFrom(v)){
          if(!(kev7Lookup[cid]||enisaLookup[cid]))continue;
          if(!acc.find(x=>x.cid===cid))acc.push({cid,sev:sevOf(v),score:v.score||"",cisa:!!kev7Lookup[cid],enisa:!!enisaLookup[cid]});
        }
        return acc;
      },[] as {cid:string;sev:SevKey;score:string;cisa:boolean;enisa:boolean}[])
      .sort((a,b)=>sevOrder[a.sev]-sevOrder[b.sev])
      .slice(0,5);
  },[vulns,kev7Lookup,enisaLookup]);

  const pct=(n:number)=>totalCves>0?((n/totalCves)*100).toFixed(1)+"%" : "—";
  const intelLoading=kev7Loading&&epssLoading;

  const cov=totalCves>0?epssMatchIds.size/totalCves:0;
  const gr=34,gcirc=2*Math.PI*gr,goff=gcirc*(1-cov);
  return(
    <div style={{display:"grid",gridTemplateColumns:"1fr 1fr 1fr",gap:12}}>

      {/* Box 1 — Top exploited in your scans */}
      <div style={{background:C.surface2,borderRadius:10,padding:"14px 16px",border:`1px solid ${C.kev}33`,boxShadow:kevMatchIds.size>0?`0 0 20px ${C.kev}22`:"none",display:"flex",flexDirection:"column",gap:10}}>
        <div style={{display:"flex",alignItems:"center",gap:7}}><FlameIcon size={13} color={C.kev}/><span style={{fontSize:12,color:C.tp,fontWeight:600,letterSpacing:"0.04em"}}>TOP EXPLOITED</span></div>
        <div style={{display:"flex",flexDirection:"column",gap:8,marginTop:2}}>
          {topExploited.slice(0,4).map((item,i)=>{const sty=SEV_STYLE[item.sev];return(
            <div key={i} style={{display:"flex",alignItems:"center",gap:6}}>
              <span style={{width:6,height:6,borderRadius:"50%",background:sty.solid,flexShrink:0,boxShadow:`0 0 6px ${sty.solid}`}}/>
              <span style={{fontSize:11,fontFamily:"ui-monospace,Menlo,monospace",color:C.tp,flex:1,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}} title={item.cid}>{item.cid}</span>
              {item.cisa&&<span style={{fontSize:8.5,fontWeight:700,color:C.kev,background:`${C.kev}22`,padding:"1px 5px",borderRadius:3,flexShrink:0}}>CISA</span>}
              {item.enisa&&<span style={{fontSize:8.5,fontWeight:700,color:"#c4b5fd",background:"rgba(196,181,253,0.13)",padding:"1px 5px",borderRadius:3,flexShrink:0}}>ENISA</span>}
            </div>
          );})}
          {topExploited.length===0&&!exploitedLoading&&<div style={{fontSize:11,color:partial?C.tt:C.ok}}>{partial?`none known-exploited in the matched sources (${partial})`:"✓ none known-exploited"}</div>}
          {exploitedLoading&&<div style={{fontSize:11,color:C.tt}}>loading…</div>}
        </div>
        <div style={{fontSize:10,color:C.tt,marginTop:"auto"}}>{kevMatchIds.size} on CISA KEV list · patch first</div>
      </div>

      {/* Box 2 — EPSS coverage gauge */}
      <div style={{background:C.surface2,borderRadius:10,padding:"14px 16px",border:"1px solid #a78bfa33",boxShadow:"0 0 20px #a78bfa18",display:"flex",flexDirection:"column",gap:8}}>
        <div style={{display:"flex",alignItems:"center",gap:7}}><span style={{fontSize:14}}>📊</span><span style={{fontSize:12,color:C.tp,fontWeight:600,letterSpacing:"0.04em"}}>EPSS</span></div>
        <div style={{display:"flex",flexDirection:"column",justifyContent:"center",flex:1,gap:8}}>
          <div style={{display:"flex",alignItems:"baseline",gap:8}}>
            <span style={{fontSize:34,fontWeight:800,color:"#a78bfa",textShadow:"0 0 16px #a78bfa66",lineHeight:1}}>{epssLoading?"…":Math.round(cov*100)+"%"}</span>
            <span style={{fontSize:11,color:C.tt,fontVariantNumeric:"tabular-nums"}}>{epssMatchIds.size} / {totalCves} CVEs scored</span>
          </div>
          <div style={{height:8,borderRadius:5,background:C.surface3,overflow:"hidden"}}>
            <div style={{height:"100%",width:`${epssLoading?0:Math.round(cov*100)}%`,background:"linear-gradient(90deg,#7c5cff,#d946ef)",boxShadow:"0 0 10px #a78bfa",borderRadius:5,transition:"width 0.6s ease"}}/>
          </div>
          <div style={{fontSize:10,color:C.tt}}>coverage — EPSS score available for your CVEs</div>
        </div>
      </div>

      {/* Box 3 — EPSS bands */}
      <div style={{background:C.surface2,borderRadius:10,padding:"14px 16px",border:`1px solid ${C.bd}`,display:"flex",flexDirection:"column",gap:8}}>
        <div style={{fontSize:12,color:C.tp,fontWeight:600,letterSpacing:"0.04em"}}>EPSS BANDS</div>
        <div style={{display:"flex",flexDirection:"column",gap:11,marginTop:4}}>
          {[
            {label:"≥ 50% critical",count:epssDist.high,color:"#ff4d6d"},
            {label:"10–50% elevated",count:epssDist.mid,color:"#ff8c42"},
            {label:"< 10% low",count:epssDist.low,color:"#4cc9f0"},
          ].map((b,i)=>(
            <div key={i} style={{display:"flex",justifyContent:"space-between",alignItems:"center"}}>
              <span style={{fontSize:10.5,color:b.color,display:"inline-flex",alignItems:"center",gap:5}}>
                <span style={{width:7,height:7,borderRadius:"50%",background:b.color,display:"inline-block",boxShadow:`0 0 6px ${b.color}`}}/>{b.label}
              </span>
              <span style={{fontSize:14,fontWeight:700,color:b.count>0?b.color:C.tt,fontVariantNumeric:"tabular-nums"}}>{b.count}</span>
            </div>
          ))}
        </div>
      </div>

    </div>
  );
}

// ── Dashboard ─────────────────────────────────────────────────────
function DashboardPage({pkgs,vulns,scanNames,metaByScan,connected,kev7Lookup,enisaLookup,epssLookup,kev7Checked,enisaChecked,kevEmpty,enisaEmpty,epssLoading}:{kevEmpty:boolean;enisaEmpty:boolean;epssLoading:boolean;pkgs:PkgRow[];vulns:VulnRow[];scanNames:string[];metaByScan:Record<string,MetaRow>;connected:boolean;kev7Lookup:Record<string,Kev7Row>;enisaLookup:Record<string,EnisaRow>;epssLookup:Record<string,EpssRow>;kev7Checked:boolean;enisaChecked:boolean;}){
  const totalPkgs=pkgs.length;const totalVulns=vulns.length;const fixAvail=vulns.filter(v=>v.fixed_version&&v.fixed_version.trim()!=="").length;
  const sevCounts:SevCounts={};for(const v of vulns){const k=sevOf(v);sevCounts[k]=(sevCounts[k]||0)+1;}const critCount=sevCounts.critical||0;
  const M=useMemo(()=>scopeMetrics(vulns,kev7Lookup,enisaLookup,epssLookup),[vulns,kev7Lookup,enisaLookup,epssLookup]);
  const vulnIds=M.ids;const vulnCveIds=M.cves;const exploitedCount=M.exploited;const highEpssCount=M.highEpss;
  const sbomLoading=!connected;const cov=vulnCoverage(metaByScan,vulns.filter(v=>srcOf(v)==="manual").length);const fl=dashboardFeedLoading({kevChecked:kev7Checked,kevRows:Object.keys(kev7Lookup).length,enisaChecked,enisaRows:Object.keys(enisaLookup).length,kevEmpty,enisaEmpty});const kev7Loading=fl.kev;const enisaLoading=fl.enisa;const intelLoading=kev7Loading&&epssLoading;
  const donutData=useMemo(()=>SEV_ORDER.filter(k=>(sevCounts[k]||0)>0).map(k=>({label:SEV_STYLE[k].label,value:sevCounts[k]||0,color:SEV_STYLE[k].solid})),[vulns]);
  const typeCount:Record<string,number>={};for(const p of pkgs){const t=p.type||"unknown";typeCount[t]=(typeCount[t]||0)+1;}
  const typeDonut=Object.entries(typeCount).sort((a,b)=>b[1]-a[1]).slice(0,6).map(([t,n])=>({label:t,value:n,color:typeColor(t)}));
  const pkgIdToScan:Record<string,string>={};for(const p of pkgs)if(p.pkg_id&&p.source_url)pkgIdToScan[p.pkg_id]=p.source_url;
  const ciCount=useMemo(()=>{const byId:Record<string,PkgRow>={};for(const p of pkgs)if(p.pkg_id)byId[p.pkg_id]=p;return vulns.filter(v=>ciContext(byId[v.pkg_id||""])).length;},[pkgs,vulns]);
  const vulnByScan:Record<string,number>={};for(const v of vulns){const s=v.source_url||pkgIdToScan[v.pkg_id||""];if(s)vulnByScan[s]=(vulnByScan[s]||0)+1;}
  const nameOf=sourceName;
  const topRepos=Object.keys(vulnByScan).sort((a,b)=>(vulnByScan[b]||0)-(vulnByScan[a]||0)).slice(0,5).map(s=>({label:nameOf(s),value:vulnByScan[s]||0,color:C.dng}));
  const tiles=[
    {label:"Sources",value:scanNames.length,loading:sbomLoading,accent:C.tp,sub:"repos + uploaded SBOMs"},
    {label:"Total Packages",value:totalPkgs,loading:sbomLoading,accent:C.acc,sub:"across all scans"},
    {label:"Vulnerabilities",value:vulnIds.size,text:cov.none?"Not matched":"",loading:sbomLoading,accent:C.dng,sub:cov.none?cov.words:(cov.partial?cov.partial+" · ":"")+(totalVulns>0?`${totalVulns.toLocaleString()} findings · ${critCount} critical${ciCount?` · ${ciCount.toLocaleString()} in CI workflows`:""}`:cov.partial?"none in the matched sources":scanNames.length?"clean":"no sources scanned yet")},
    {label:"Exploited (KEV)",value:exploitedCount,text:cov.none?"Not matched":"",loading:!cov.none&&fl.exploited,accent:C.kev,sub:tileWords(cov,"on CISA / ENISA KEV")},
    {label:"EPSS ≥ 50%",value:highEpssCount,text:cov.none?"Not matched":"",loading:!cov.none&&epssLoading,accent:"#a78bfa",sub:tileWords(cov,"high exploit probability")},
    {label:"Fix Available",value:fixAvail,text:cov.none?"Not matched":"",loading:sbomLoading,accent:C.ok,sub:tileWords(cov,scanNames.length?"patches exist":"no sources scanned yet")},
  ];

  return(
    <div>
      <div style={{marginBottom:24}}>
        <div style={{fontSize:22,fontWeight:700,color:C.tp,marginBottom:4}}>Dashboard</div>
        <div style={{display:"flex",alignItems:"center",gap:16,flexWrap:"wrap"}}>
          <div style={{fontSize:13,color:C.tt}}>{connected?`Live · ${scanNames.length} sources · ${cov.none?"vulnerabilities not matched yet":`${totalVulns} vulns`}${cov.partial?` · ${cov.partial}`:""}`:"Connecting to live data…"}</div>
          <div style={{display:"flex",gap:8,flexWrap:"wrap"}}>
            {[{label:"SBOM",loaded:!sbomLoading,color:C.acc},{label:"CISA KEV",loaded:!kev7Loading,color:C.kev},{label:"ENISA KEV",loaded:!enisaLoading,color:"#c4b5fd"},{label:"EPSS",loaded:!epssLoading,color:"#a78bfa"}].map((t,i)=>(
              <span key={i} data-testid={`feed-badge-${t.label}`} data-state={t.loaded?"ready":"loading"} style={{display:"inline-flex",alignItems:"center",gap:5,fontSize:11,color:t.loaded?t.color:C.tt,background:t.loaded?t.color+"18":"rgba(148,163,184,0.06)",border:`1px solid ${t.loaded?t.color+"40":C.bd}`,padding:"3px 8px",borderRadius:4}}>
                {t.loaded?<svg width="9" height="9" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round"><path d="M20 6L9 17l-5-5"/></svg>:<span style={{width:8,height:8,border:`1.5px solid rgba(148,163,184,0.3)`,borderTopColor:C.acc,borderRadius:"50%",display:"inline-block",animation:"spin 0.8s linear infinite"}}/>}
                {t.label}
              </span>
            ))}
          </div>
        </div>
      </div>

      <div style={{display:"grid",gridTemplateColumns:"repeat(6,1fr)",gap:12,marginBottom:24}}>
        {tiles.map((t,i)=>(
          <div key={i} style={{background:C.surface,border:`1px solid ${C.bd}`,borderRadius:12,padding:"16px 18px",position:"relative",overflow:"hidden"}}>
            <div style={{position:"absolute",top:0,left:0,right:0,height:3,background:t.loading?"rgba(148,163,184,0.15)":t.accent,opacity:t.loading?1:0.7,borderRadius:"12px 12px 0 0",animation:t.loading?"pulse 1.2s ease infinite":"none"}}/>
            <div style={{fontSize:11,color:C.tt,fontWeight:500,textTransform:"uppercase",letterSpacing:"0.08em",marginBottom:10}}>{t.label}</div>
            <div style={{fontSize:28,fontWeight:700,color:t.loading?C.tt:t.accent,fontVariantNumeric:"tabular-nums",marginBottom:6}}>
              {t.loading?<span style={{display:"inline-block",width:48,height:28,borderRadius:6,background:"rgba(148,163,184,0.1)",animation:"pulse 1.2s ease infinite",verticalAlign:"middle"}}/>:t.text?<span style={{fontSize:18}}>{t.text}</span>:t.value.toLocaleString()}
            </div>
            <div style={{fontSize:11,color:C.tt}}>{t.sub}</div>
          </div>
        ))}
      </div>

      <div style={{display:"grid",gridTemplateColumns:"1fr 300px 300px",gap:16,marginBottom:16}}>
        <div style={{background:C.surface,border:`1px solid ${C.bd}`,borderRadius:12,padding:"20px 22px"}}>
          <div style={{display:"flex",justifyContent:"space-between",alignItems:"flex-start",marginBottom:16}}>
            <div>
              <div style={{fontSize:13,color:C.ts,marginBottom:4}}>Top 5 Vulnerable Sources</div>
              <div style={{fontSize:cov.none?18:26,fontWeight:700,color:C.tp}}>{cov.none?"Not matched":totalVulns.toLocaleString()}</div>
              <div style={{fontSize:11,color:C.tt,marginTop:3}}>{sbomLoading?"loading…":cov.none?cov.words:`${scanNames.length} sources · ${critCount} critical${cov.partial?` · ${cov.partial}`:""}`}</div>
            </div>
            {!fl.exploited&&exploitedCount>0&&<span style={{background:"rgba(251,146,60,0.12)",color:"#fdba74",fontSize:11,fontWeight:600,padding:"4px 10px",borderRadius:6,border:"1px solid rgba(251,146,60,0.3)",display:"inline-flex",alignItems:"center",gap:5}}><FlameIcon size={11} color={C.kev}/>{exploitedCount} exploited</span>}
          </div>
          <VulnsByRepoChart scanNames={scanNames} vulns={vulns} pkgs={pkgs} loading={sbomLoading} metaByScan={metaByScan} emptyWords={cov.words||undefined}/>
        </div>

        <div style={{background:C.surface,border:`1px solid ${C.bd}`,borderRadius:12,padding:"20px 22px"}}>
          <div style={{fontSize:13,color:C.ts,marginBottom:4}}>Severity Breakdown</div>
          <div style={{fontSize:11,color:C.tt,marginBottom:14}}>from vuln scan data</div>
          <div style={{display:"flex",gap:16,alignItems:"center"}}>
            <MiniDonut data={donutData}/>
            <div style={{display:"flex",flexDirection:"column",gap:7,minWidth:0,flex:1}}>
              {donutData.length>0?donutData.map((d,i)=><div key={i} style={{display:"flex",alignItems:"center",gap:7}}><div style={{width:8,height:8,borderRadius:2,background:d.color,flexShrink:0}}/><span style={{fontSize:11,color:C.ts,flex:1,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}}>{d.label}</span><span style={{fontSize:11,color:C.tp,fontWeight:600,fontVariantNumeric:"tabular-nums"}}>{d.value}</span></div>):cov.none?<div data-testid="severity-not-matched" style={{fontSize:11,color:C.tt}}>{cov.words}</div>:SEV_ORDER.slice(0,4).map(k=><div key={k} style={{display:"flex",alignItems:"center",gap:7}}><div style={{width:8,height:8,borderRadius:2,background:"rgba(148,163,184,0.15)",flexShrink:0,animation:"pulse 1.2s ease infinite"}}/><div style={{flex:1,height:10,borderRadius:3,background:"rgba(148,163,184,0.08)",animation:"pulse 1.2s ease infinite"}}/></div>)}
            </div>
          </div>
        </div>

        <div style={{background:C.surface,border:`1px solid ${C.bd}`,borderRadius:12,padding:"20px 22px"}}>
          <div style={{fontSize:13,color:C.ts,marginBottom:4}}>Package Ecosystem</div>
          <div style={{fontSize:11,color:C.tt,marginBottom:14}}>{pkgs.length.toLocaleString()} packages loaded</div>
          <div style={{display:"flex",gap:16,alignItems:"center"}}>
            <MiniDonut data={typeDonut}/>
            <div style={{display:"flex",flexDirection:"column",gap:7,minWidth:0,flex:1}}>
              {typeDonut.length>0?typeDonut.map((d,i)=><div key={i} style={{display:"flex",alignItems:"center",gap:7}}><div style={{width:8,height:8,borderRadius:2,background:d.color,flexShrink:0}}/><span style={{fontSize:11,color:C.ts,flex:1,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}}>{d.label}</span><span style={{fontSize:11,color:C.tp,fontWeight:600,fontVariantNumeric:"tabular-nums"}}>{d.value}</span></div>):[80,65,50,40,30].map((_,i)=><div key={i} style={{display:"flex",alignItems:"center",gap:7}}><div style={{width:8,height:8,borderRadius:2,background:"rgba(148,163,184,0.15)",flexShrink:0,animation:"pulse 1.2s ease infinite"}}/><div style={{flex:1,height:10,borderRadius:3,background:"rgba(148,163,184,0.08)",animation:"pulse 1.2s ease infinite"}}/></div>)}
            </div>
          </div>
        </div>
      </div>

      <div>
        {/* Expanded Threat Intel Coverage */}
        <div style={{background:C.surface,border:`1px solid ${C.bd}`,borderRadius:12,padding:"20px 22px"}}>
          <div style={{fontSize:13,color:C.ts,marginBottom:2}}>Threat Intelligence Coverage</div>
          <div style={{fontSize:11,color:C.tt,marginBottom:14}}>
            {cov.none?cov.words:<>{vulnCveIds.size} unique CVEs in your scans · <span style={{color:!fl.exploited&&exploitedCount>0?C.kev:C.tt,fontWeight:!fl.exploited&&exploitedCount>0?600:400}}>{fl.exploited?"…":exploitedCount} actively exploited</span></>}
          </div>
          {!cov.none&&<ThreatIntelPanel
            vulns={vulns} vulnCveIds={vulnCveIds}
            kev7Lookup={kev7Lookup} enisaLookup={enisaLookup} epssLookup={epssLookup}
            kev7Loading={kev7Loading} enisaLoading={enisaLoading} epssLoading={epssLoading} exploitedLoading={fl.exploited} partial={cov.partial}
          />}
        </div>
      </div>
    </div>
  );
}

// ── The app's SBOM scans connection, reached through the app ─────
// Scans run on the app's "SBOM scans" connection (otdots.sbom). Its TableSpaces are
// bound to every target of it (decision 0004, platform CC-126), so each repository
// added here is scanned beside the others, its rows told apart by source_url.
// Every request to the connection goes through the app's one client of it,
// app/lib/sbomTargets.ts (decision 0004): the app's connection forward for a change,
// its read forward for the target list, so the edge's gate decides (platform CC-115).
// Add Repo sends what the connection's Streams list sends (saveTarget, with own),
// and Run Scan its action (runScan); editing stays there.
// The AppNode waits a few seconds for a forwarded request; an action still running
// on the edge comes back as this.
const isForwardTimeout=(e:any)=>/did not answer|timed out/i.test(String(e?.message||e));
type ScanTarget={id:string;kind:string;address:Record<string,any>;secrets?:Record<string,string>;state:string};
// A target is matched to its scans by its address, written loosely (with or without https:// or .git).
const normTarget=(u:string)=>String(u||"").trim().toLowerCase().replace(/^https?:\/\//,"").replace(/\/+$/,"").replace(/\.git$/,"");
// A scan row's key, compared as Add Repo compares addresses (CC-108): a repository loosely, an
// image's reference (or an uploaded SBOM's sbom: name) as written, since a tag is case-sensitive.
const scanKey=(u:string)=>{const t=String(u||"").trim();return /^(https?:\/\/|git@|ssh:\/\/)/i.test(t)?normTarget(t):t;};
// One source's key for "Scanning…": an uploaded SBOM's target id (any file name), else its scan row's key.
const srcKey=(u:string)=>sbomSource(String(u||"").trim())?.id??scanKey(u);
// Which sources read "Scanning…" on every page, and what this tab starts (decision 0006): begin notes what is
// known of a source before the request; its answer remembers the start, until a result or the scan time limit.
type ScanState={scanning:Set<string>;begin:(key:string,timeoutSec:number)=>()=>void};
const ScanCtx=createContext<ScanState>({scanning:new Set(),begin:()=>()=>{}});
// The tab's storage, or this page's memory where the browser gives none.
const pageMemory:Record<string,string>={};
const scanStore=()=>tabStore()??{getItem:(k:string)=>pageMemory[k]??null,setItem:(k:string,v:string)=>{pageMemory[k]=v;}};
// When the newest scan of a target finished (ms since epoch), 0 when never scanned.
const lastScanAt=(metaByScan:Record<string,MetaRow>,url:string)=>{const k=normTarget(url);let at=0;for(const [key,m] of Object.entries(metaByScan||{})){if(normTarget(m?.source_url||key)!==k)continue;const raw=String(m?.scan_at||"");const n=Number(raw);const ts=n?(n<1e12?n*1000:n):(Date.parse(raw)||0);if(ts>at)at=ts;}return at;};
// The target's three analyser boxes (REQ-001 R-012: each named after the tool that runs it).
const ANALYSES:[string,string,string][]=[["ai_models","AIBoMGen","which AI models the code uses (Hugging Face), and their findings"],["python_usage","SBOM-Augmentor","which Python packages the code really imports"],["ansible","InfraMapper","which Ansible modules the playbooks use, and their weaknesses"]];
const SCHEDULES:[number,string][]=[[0,"Run Scan only"],[86400,"Daily"],[604800,"Weekly"]];
const scheduleLabel=(s:any)=>{const n=Number(s||0);const f=SCHEDULES.find(([v])=>v===n);return f?f[1]:`Every ${Math.round(n/3600)} h`;};
// The connection's repository and image targets (Kind sbom, url_type "sbom", is Add SBOM's),
// read page by page (the platform answers at most 100 a page, with streams_total), with the
// connection's scan time limit, or the read's error. Read only when the host says the member
// may change the app's connections (decision 4's one rule; the edge's CC-115 gate decides it).
function useScanTargets(natsClient:any,manager:boolean){
  const[targets,setTargets]=useState<ScanTarget[]|null>(null);const[refused,setRefused]=useState("");const[timeoutSec,setTimeoutSec]=useState(600);
  const load=async():Promise<ScanTarget[]|null>=>{try{
    const r=await readTargets(natsClient);
    const list=(r.targets as ScanTarget[]).filter(s=>s&&String(s.address?.url_type||"repository")!=="sbom");setTargets(list);setTimeoutSec(r.timeoutSec);setRefused("");return list;
  }catch(e:any){setTargets(null);setRefused(String(e?.message||e));return null;}};
  useEffect(()=>{if(natsClient&&manager)load();},[natsClient,manager]);
  return{targets,refused,timeoutSec,load};
}
const ROLES_SENTENCE="Adding a repository or image needs a role in this app that may change its connections: the app's Admin, a Developer for the app, or Connections and values · Change. The repositories and images scanned so far are on Sources.";
// While a scan of the target runs, whoever started it, the row reads "Scanning…" and Run Scan is off
// (decision 0006). A Run Scan pressed here says how it ended: a result, or none within the scan time
// limit and a minute (a connector before 1.2.1 writes no row; decision 4).
function TargetRow({t,metaByScan,scans,natsClient,timeoutSec,removable,nested=[],removeWith={},onGone,onNote}:{t:ScanTarget;metaByScan:Record<string,MetaRow>;scans:Record<string,AnStatus>;natsClient:any;timeoutSec:number;removable?:boolean;nested?:string[];removeWith?:RemoveWith;onGone?:(said:string)=>void;onNote?:(note:string)=>void}){
  const url=String(t.address?.url||"");const at=lastScanAt(metaByScan,url);const isImage=t.address?.url_type==="image";
  // The newest outcome of the connector's scan rows for this address.
  const scanSt:AnStatus|undefined=scans?.[scanKey(url)];const sx=scanSt?.scan_xuid||"";
  const[dropping,setDropping]=useState(false);
  // Remove (decision 4, answer A): the target, its scanned rows, then its hand-added packages;
  // the edge's refusal is shown as it comes and deletes nothing.
  // A slow or unanswered remove answers as an uploaded SBOM's (R-017, T1925).
  const remove=async()=>{if(!window.confirm(`Remove ${shortUrl(url)}, its findings and the packages added to it by hand?${alsoGoes(nested)}`))return;setDropping(true);setSaid("");
    const r=await removeRepoRow(natsClient,url,t.id,shortUrl(url),tabStore(),removeWith);
    if("reload" in r){window.location.reload();return;}
    if("gone" in r&&onGone){onGone(r.gone);return;}
    if("note" in r&&onNote){onNote(r.note);return;}
    setSaid("note" in r?r.note:removeGoneSaid(r));setDropping(false);}; // only an edge refusal reads "Remove refused" (T2048)
  const[asking,setAsking]=useState(false);const[busy,setBusy]=useState(false);const[said,setSaid]=useState("");const[pressed,setPressed]=useState<{sx:string;at:number}|null>(null);const[staleSx,setStaleSx]=useState<string|null>(null);
  const{scanning,begin}=useContext(ScanCtx);const running=scanning.has(scanKey(url));
  useEffect(()=>{if(!pressed||running)return;setPressed(null);
    if(sx&&sx!==pressed.sx)setSaid(scanSt?.status==="failed"?"":"Scan finished.");
    else if(at>pressed.at)setSaid("Scan finished.");
    else{setStaleSx(pressed.sx);setSaid(`No result within the scan time limit (${limitLabel(timeoutSec)}): the scan failed or is still waiting; the connection's log says why (Connections → SBOM scans).`);}
  },[pressed,running,at,sx,timeoutSec]);
  const run=async()=>{setBusy(true);setSaid("");const was={sx,at},started=begin(scanKey(url),timeoutSec);const go=(words:string)=>{started();setPressed(was);setSaid(words);};
    try{await runScan(natsClient,t.id);go("Scan started — results will appear here when it finishes.");}catch(e:any){if(isForwardTimeout(e))go("Scan running on the edge — results will appear when it finishes.");else setSaid("Run Scan refused: "+String(e?.message||e));}setBusy(false);setAsking(false);};
  const btn:any={fontSize:12,padding:"6px 12px",borderRadius:8,cursor:"pointer",border:`1px solid ${C.bd}`,background:C.surface,color:C.ts,whiteSpace:"nowrap"};
  return(<div data-testid="scan-target" style={{display:"grid",gridTemplateColumns:"minmax(0,2fr) 130px 190px auto",gap:12,alignItems:"center",padding:"11px 14px",borderTop:`1px solid ${C.bd}`}}>
    <div style={{minWidth:0}}><div style={{fontSize:13.5,fontWeight:600,color:C.tp,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}} title={url}><span data-testid="scan-target-kind" style={{fontSize:11,fontWeight:500,color:C.tt,border:`1px solid ${C.bd}`,borderRadius:6,padding:"1px 6px",marginRight:8}}>{isImage?"Image":"Repository"}</span>{shortUrl(url)}</div>{said&&<div role="status" style={{fontSize:12,color:/refused|No result/.test(said)?C.dng:C.tt,marginTop:3}}>{said}</div>}{!running&&scanSt?.status==="failed"&&sx!==staleSx&&<ScanFailed st={scanSt}/>}</div>
    <div style={{fontSize:12.5,color:C.ts}}>{scheduleLabel(t.address?.poll_interval_sec)}</div>
    <div style={{fontSize:12.5,color:C.ts}}>{running?"Scanning…":at?"Last scan "+new Date(at).toLocaleString():"Not scanned yet"}</div>
    <div style={{display:"flex",gap:6,justifyContent:"flex-end"}}>{asking&&!running?<><span style={{fontSize:12,color:C.ts,alignSelf:"center"}}>Scan this target in full now?</span><button disabled={busy} onClick={run} style={{...btn,background:C.acc,borderColor:C.acc,color:"#fff",fontWeight:600}}>{busy?"Starting…":"Run Scan"}</button><button onClick={()=>setAsking(false)} style={btn}>Cancel</button></>:<><button disabled={running||dropping} onClick={()=>setAsking(true)} style={btn}>Run Scan</button>{removable&&<button disabled={dropping} onClick={remove} style={{...btn,color:C.dng}}>{dropping?"Removing…":"Remove"}</button>}</>}</div>
  </div>);
}
// Sources' list of the connection's targets: offered only when the host says the member may
// change the app's connections (useCanManageConnections, as Uploaded SBOMs asks it; decision 4's
// one rule). The edge's CC-115 gate decides the read either way (proved by
// TestNATS_ImportedConnectorWizardRequests "refused: a User of the app with no app role …").
// Anyone else sees the scanned repositories alone; any other read error is shown with a Retry.
// A repository's or image's source with scanned rows or hand-added packages but no target
// (removed on the connection's Streams list, or rows a failed delete left) is listed after the
// targets with Remove: its rows alone, then its hand-added packages (platform CC-122, address form).
// The targets are read once, in RepoList, which also decides its no-scans line from them (T1950).
function ScanTargets({natsClient,read,access,metaByScan,scans,onAddRepo}:{natsClient:any;read:ReturnType<typeof useScanTargets>;access:boolean|undefined;metaByScan:Record<string,MetaRow>;scans:Record<string,AnStatus>;onAddRepo:()=>void}){
  const manager=access===true;
  const{targets,refused,timeoutSec,load}=read;
  const notice=addRepoNotice(access,targets?"":refused);
  // Remove needs the connection right and the delete grant on the hand-added packages (R-017, mayRemove, T1913).
  const grants=useAppAccessInfo();const canRemove=mayRemove(manager,ts=>grants?entityVerbs(grants.grants,ts):"CRED"); // no access info: a host that gives none (useAppAccessInfo)
  const[hand,setHand]=useState<string[]>([]);const[busy,setBusy]=useState("");const[err,setErr]=useState("");
  useEffect(()=>{if(targets&&natsClient)handAddedSources(natsClient).then(setHand).catch(()=>setHand([]));},[targets,natsClient]);
  const gone=useMemo(()=>targets?goneSources(targets.map(x=>String(x.address?.url||"")),[...Object.keys(metaByScan||{}),...hand]):[],[targets,metaByScan,hand]);
  // A Remove asks the edge in every form the rows were written in and refuses a live twin that
  // differs only by surrounding spaces (R-017, T2043): the live targets and each entry's stored forms.
  const live=(targets||[]).map(x=>({id:x.id,url:String(x.address?.url||"")}));
  const formsOf=(entries:string[])=>entries.flatMap(e=>storedForms(e,(metaByScan?.[String(e||"").trim()]?.stored_urls||"").split("\n")));
  const[note,setNote]=useState("");const pending=removing(tabStore());const later=useRef<ReturnType<typeof setTimeout>|null>(null);
  useEffect(()=>()=>{if(later.current)clearTimeout(later.current);},[]);
  const noted=(n:string)=>{setNote(n);if(!later.current)later.current=setTimeout(()=>window.location.reload(),REMOVE_RELOAD_MS);load();};
  const removeGone=async(su:string)=>{if(!window.confirm(`Remove ${shortUrl(su)}'s findings and the packages added to it by hand?${alsoGoes(beneath(gone,su))}`))return;setBusy(su);setErr("");setNote("");
    const r=await removeRepoRow(natsClient,su,undefined,shortUrl(su),tabStore(),{live,forms:formsOf([su,...beneath(gone,su)])});
    if("reload" in r){window.location.reload();return;}
    if("note" in r)noted(r.note);
    else{setErr(removeGoneSaid(r));if("gone" in r)load();} // gone: its rows went; the entry stays by its hand-added packages (T1952)
    setBusy("");};
  if(notice==="error")return(<div role="alert" data-testid="scan-targets-error" style={{background:C.surface,border:`1px solid ${C.bd}`,borderRadius:12,marginBottom:20,padding:"12px 14px",fontSize:13,color:C.dng,display:"flex",alignItems:"center",gap:12}}><span>The added repositories and images could not be read: {refused}</span><button onClick={()=>load()} style={{marginLeft:"auto",fontSize:12,padding:"6px 12px",borderRadius:8,cursor:"pointer",border:`1px solid ${C.bd}`,background:C.surface,color:C.ts}}>Retry</button></div>);
  if(notice||!targets)return null;
  return(<div data-testid="scan-targets" style={{background:C.surface,border:`1px solid ${C.bd}`,borderRadius:12,marginBottom:20,overflow:"hidden"}}>
    <div style={{display:"flex",alignItems:"center",gap:8,padding:"12px 14px"}}><span style={{fontSize:14,fontWeight:600,color:C.tp}}>Added repositories and images</span><span style={{fontSize:12,color:C.tt}}>{targets.length}</span><span style={{marginLeft:"auto",fontSize:12,color:C.tt}}>Add one on Add Repo · edit on Connections → SBOM scans</span></div>
    {targets.length===0?<div data-testid="scan-targets-empty" style={{padding:"14px",borderTop:`1px solid ${C.bd}`,fontSize:13,color:C.tt,display:"flex",alignItems:"center",gap:12}}><span>No repositories or images yet. Add the first one to scan it.</span><button onClick={onAddRepo} style={{fontSize:13,padding:"6px 14px",border:`1px solid ${C.acc}`,borderRadius:8,background:C.acc,color:"#fff",fontWeight:600,cursor:"pointer"}}>Add Repo</button></div>:targets.map(x=><TargetRow key={x.id} t={x} metaByScan={metaByScan} scans={scans} natsClient={natsClient} timeoutSec={timeoutSec} removable={canRemove} nested={beneath(gone,String(x.address?.url||""))} removeWith={{live,forms:formsOf([String(x.address?.url||""),...beneath(gone,String(x.address?.url||""))])}} onGone={(said)=>{setErr(said.charAt(0).toUpperCase()+said.slice(1));load();}} onNote={noted}/>)}
    {note&&<div role="status" style={{padding:"8px 14px",borderTop:`1px solid ${C.bd}`,fontSize:12,color:C.tt}}>{note.charAt(0).toUpperCase()+note.slice(1)}</div>}
    {err&&<div role="alert" style={{padding:"8px 14px",borderTop:`1px solid ${C.bd}`,fontSize:12,color:C.dng}}>{err}</div>}
    {gone.map(su=><div key={su} data-testid="scan-target-gone" style={{display:"grid",gridTemplateColumns:"minmax(0,2fr) auto",gap:12,alignItems:"center",padding:"11px 14px",borderTop:`1px solid ${C.bd}`}}>
      <div style={{minWidth:0}}><div style={{fontSize:13.5,fontWeight:600,color:C.tp,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}} title={su}>{shortUrl(su)}</div><div style={{fontSize:12,color:C.kev,marginTop:3}}>{pending[su]?"still being removed":"no longer scanned — its rows remain"}</div></div>
      {canRemove&&<div style={{display:"flex",justifyContent:"flex-end"}}><button disabled={!!busy} onClick={()=>removeGone(su)} style={{fontSize:12,padding:"6px 12px",borderRadius:8,cursor:"pointer",border:`1px solid ${C.bd}`,background:C.surface,color:C.dng,whiteSpace:"nowrap"}}>{busy===su?"Removing…":"Remove"}</button></div>}
    </div>)}
    {showRemoveRoles(manager,canRemove,targets.length+gone.length)&&<div data-testid="scan-targets-remove-roles" style={{padding:"8px 14px",borderTop:`1px solid ${C.bd}`,fontSize:12,color:C.tt}}>{REMOVE_ROLES}</div>}
  </div>);
}

// ── Add Repo page ─────────────────────────────────────────────────
function AddRepoPage({natsClient,metaByScan,scans,onSources}:{natsClient:any;metaByScan:Record<string,MetaRow>;scans:Record<string,AnStatus>;onSources:()=>void}){
  const access=useCanManageConnections();const manager=access===true;
  const{targets,refused,timeoutSec,load}=useScanTargets(natsClient,manager);
  const notice=addRepoNotice(access,targets?"":refused);
  const[kind,setKind]=useState<"repository"|"image">("repository");const isImage=kind==="image";
  const[url,setUrl]=useState("");const[token,setToken]=useState("");const[regUser,setRegUser]=useState("");const[poll,setPoll]=useState(86400);
  const[an,setAn]=useState<Record<string,boolean>>({ai_models:false,python_usage:false,ansible:false});
  const[busy,setBusy]=useState(false);const[err,setErr]=useState("");const[added,setAdded]=useState<ScanTarget|null>(null);
  const lbl:any={fontSize:12,color:C.ts,fontWeight:500,display:"block",marginBottom:6};
  const inp:any={width:"100%",boxSizing:"border-box",fontSize:14,padding:"10px 14px",border:`1px solid ${C.bd}`,borderRadius:8,background:C.surface2,color:C.tp,outline:"none"};
  const{begin}=useContext(ScanCtx);
  const submit=async()=>{const u=url.trim();if(!u)return;setBusy(true);setErr("");const started=begin(scanKey(u),timeoutSec);try{
    // A repository's address is compared loosely; an image's reference as written (a tag is case-sensitive).
    const same=(x:ScanTarget)=>isImage?x.address?.url_type==="image"&&String(x.address?.url||"").trim()===u:x.address?.url_type!=="image"&&normTarget(String(x.address?.url||""))===normTarget(u);
    // An image: its reference, an optional registry user and password or token (the manifest's
    // registry_username / registry_password); no analysers, which read a repository's source tree.
    const address:any=isImage?{url:u,url_type:"image",poll_interval_sec:poll,...(regUser.trim()?{registry_username:regUser.trim()}:{})}:{url:u,url_type:"repository",poll_interval_sec:poll,...an};
    // The targets are read again first; a failed read saves nothing (saveIfNew, decision 4).
    const r:any=await saveIfNew(load,same,()=>addRepoSave(natsClient,address,token,isImage));
    if(r==="dup"){setErr(`That ${isImage?"image":"repository"} is already added: see Sources.`);return;}
    started(); // the connector scans a new target at once: Sources reads "Scanning…" from here on
    setAdded({id:String(r?.id||""),kind:"stream",address:{url:u,url_type:kind,poll_interval_sec:poll},state:String(r?.state||"")});setToken("");setRegUser("");setAn({ai_models:false,python_usage:false,ansible:false});load();
  }catch(e:any){setErr(String(e?.message||e));}finally{setBusy(false);}};
  // Add is refused while the targets could not be read: a Retry must read them first (decision 4).
  const ok=!!url.trim()&&!busy&&notice!=="error";
  return(<div style={{maxWidth:680}}>
    <div style={{fontSize:22,fontWeight:700,color:C.tp,marginBottom:4}}>Add a repository or image</div>
    <div style={{fontSize:13,color:C.tt,marginBottom:20}}>Adds a repository or a container image to the app's SBOM scans connection; it is scanned beside the others and listed on Sources.</div>
    {notice==="wait"?<div data-testid="addrepo-access-wait" style={{fontSize:13,color:C.tt}}>Checking whether you may add a repository or image…</div>:
    notice==="roles"?<div role="alert" style={{background:C.surface,border:`1px solid ${C.bd}`,borderRadius:12,padding:"18px",fontSize:13,color:C.ts}}>{ROLES_SENTENCE}</div>:
    added?<div style={{background:"rgba(52,211,153,0.08)",border:"1px solid rgba(52,211,153,0.3)",borderRadius:12,padding:"22px",display:"flex",flexDirection:"column",gap:12}}>
      <div style={{fontSize:16,fontWeight:600,color:C.ok}}>{added.address.url_type==="image"?"Image added":"Repository added"}</div>
      <div style={{fontSize:13,color:C.ts}}>{String(added.address.url)} · {scheduleLabel(added.address.poll_interval_sec)}</div>
      {added.id&&<div style={{border:`1px solid ${C.bd}`,borderRadius:10,background:C.surface,overflow:"hidden"}}><TargetRow t={added} metaByScan={metaByScan} scans={scans} natsClient={natsClient} timeoutSec={timeoutSec}/></div>}
      <div style={{display:"flex",gap:10}}><button onClick={onSources} style={{fontSize:13,padding:"8px 18px",border:`1px solid ${C.acc}`,borderRadius:8,background:C.acc,color:"#fff",fontWeight:600,cursor:"pointer"}}>Open Sources</button><button onClick={()=>{setAdded(null);setUrl("");setErr("");}} style={{fontSize:13,padding:"8px 18px",border:`1px solid ${C.bd}`,borderRadius:8,background:C.surface,color:C.ts,cursor:"pointer"}}>Add another</button></div>
    </div>:
    <div style={{background:C.surface,border:`1px solid ${C.bd}`,borderRadius:14,padding:"22px",display:"grid",gridTemplateColumns:"1fr 1fr",gap:14}}>
      {notice==="error"&&<div role="alert" data-testid="addrepo-read-error" style={{gridColumn:"1 / -1",fontSize:12.5,color:C.dng,display:"flex",alignItems:"center",gap:10}}><span>The repositories and images already added could not be read: {refused}</span><button onClick={()=>load()} style={{marginLeft:"auto",fontSize:12,padding:"5px 12px",borderRadius:8,cursor:"pointer",border:`1px solid ${C.bd}`,background:C.surface,color:C.ts}}>Retry</button></div>}
      <div role="radiogroup" aria-label="What to scan" style={{gridColumn:"1 / -1",display:"flex",gap:8}}>{([["repository","Repository"],["image","Container image"]] as const).map(([k,l])=>{const on=kind===k;return<button key={k} role="radio" aria-checked={on} onClick={()=>{setKind(k);setErr("");setToken("");setRegUser("");}} style={{fontSize:13,padding:"7px 16px",borderRadius:999,cursor:"pointer",border:on?`1px solid ${C.acc}`:`1px solid ${C.bd}`,background:on?"rgba(91,157,255,0.14)":C.surface,color:on?C.acc:C.ts,fontWeight:500}}>{l}</button>;})}</div>
      {isImage?<div style={{gridColumn:"1 / -1"}}><label htmlFor="addrepo-url" style={lbl}>Image reference</label><input id="addrepo-url" value={url} onChange={e=>setUrl(e.target.value)} placeholder="alpine:3.20 or ghcr.io/owner/image:tag" style={inp}/><div style={{fontSize:11,color:C.tt,marginTop:4}}>Docker Hub when no registry is named</div></div>:
      <div style={{gridColumn:"1 / -1"}}><label htmlFor="addrepo-url" style={lbl}>Repository URL</label><input id="addrepo-url" value={url} onChange={e=>setUrl(e.target.value)} placeholder="https://github.com/org/repo" style={inp}/></div>}
      {isImage&&<div><label htmlFor="addrepo-reguser" style={lbl}>Registry user name <span style={{color:C.tt,fontWeight:400}}>optional</span></label><input id="addrepo-reguser" value={regUser} onChange={e=>setRegUser(e.target.value)} autoComplete="off" placeholder="For a private registry" style={inp}/></div>}
      <div><label htmlFor="addrepo-token" style={lbl}>{isImage?"Registry password or token":"Access token"} <span style={{color:C.tt,fontWeight:400}}>optional</span></label><input id="addrepo-token" value={token} onChange={e=>setToken(e.target.value)} type="password" autoComplete="off" placeholder={isImage?"For a private image":"For a private repository"} style={inp}/><div style={{fontSize:11,color:C.tt,marginTop:4}}>Kept by the connection, never shown again</div></div>
      <div><label htmlFor="addrepo-schedule" style={lbl}>Schedule</label><select id="addrepo-schedule" value={poll} onChange={e=>setPoll(Number(e.target.value))} style={inp}>{SCHEDULES.map(([v,l])=><option key={v} value={v}>{l}</option>)}</select></div>
      {!isImage&&<div style={{gridColumn:"1 / -1"}}><div style={lbl}>Analyses <span style={{color:C.tt,fontWeight:400}}>besides the package scan, each optional</span></div>{ANALYSES.map(([k,name,what])=><label key={k} style={{display:"flex",gap:8,alignItems:"flex-start",fontSize:13,color:C.tp,marginBottom:6,cursor:"pointer"}}><input type="checkbox" checked={!!an[k]} onChange={e=>{const v=e.target.checked;setAn(a=>({...a,[k]:v}));}}/><span><b>{name}</b> <span style={{color:C.ts}}>— {what}</span></span></label>)}</div>}
      {err&&<div role="alert" style={{gridColumn:"1 / -1",fontSize:12.5,color:C.dng}}>{err}</div>}
      <button onClick={submit} disabled={!ok} style={{gridColumn:"1 / -1",width:"100%",padding:"11px",borderRadius:9,border:"none",background:ok?"linear-gradient(135deg,#5b9dff,#a78bfa)":"rgba(148,163,184,0.12)",color:ok?"#fff":C.tt,fontSize:14,fontWeight:600,cursor:ok?"pointer":"default"}}>{busy?"Adding…":isImage?"Add Image":"Add Repository"}</button>
    </div>}
  </div>);
}

// Add SBOM's own page (?nav=addsbom, R-009, T2020): the same form as the button on Sources, to the
// same person (useCanManageConnections, addSbomNotice); anyone else reads ADD_SBOM_ROLES. A Save
// opens Sources (onSources), whose Uploaded SBOMs reads the targets again and lists the new card; a
// Save that lands after a Cancel (late) keeps the page and its new form; the form says where that
// SBOM is while it holds no new file (AddSbomState.late, T2036).
function AddSbomPage({natsClient,onSources}:{natsClient:any;onSources:()=>void}){
  const notice=addSbomNotice(useCanManageConnections());
  return(<div style={{maxWidth:680}}>
    <div style={{fontSize:22,fontWeight:700,color:C.tp,marginBottom:4}}>Add an SBOM</div>
    <div style={{fontSize:13,color:C.tt,marginBottom:20}}>Uploads a CycloneDX or SPDX JSON SBOM to the app's SBOM scans connection; it is matched like a repository and listed on Sources under Uploaded SBOMs.</div>
    {notice==="wait"?<div data-testid="addsbom-access-wait" style={{fontSize:13,color:C.tt}}>Checking whether you may add an SBOM…</div>:
    notice==="roles"?<div role="alert" data-testid="addsbom-roles" style={{background:C.surface,border:`1px solid ${C.bd}`,borderRadius:12,padding:"18px",fontSize:13,color:C.ts}}>{ADD_SBOM_ROLES}</div>:
    <div data-testid="addsbom-form" style={{background:C.surface,border:`1px solid ${C.bd}`,borderRadius:14,padding:"22px"}}><AddSbom natsClient={natsClient} onSaved={(l)=>{if(!l)onSources();}} standing/></div>}
  </div>);
}

// ── Repo List ─────────────────────────────────────────────────────
// The analyser line of a Sources card: "Scanning…" while its scan runs or any analyser of the target is queued,
// otherwise the teal AI chip when its latest ai-models run has models, and the words of a failed or skipped run.
const anLabel=(id:string)=>ANALYSERS.find(a=>a.id===id)?.label||id;
function AnalyserLine({st,scanSt,running}:{st:Record<string,AnStatus>;scanSt?:AnStatus;running:boolean}){
  const all=Object.values(st||{});const queued=running||all.some(x=>x.status==="queued");const ai=st?.["ai-models"];const n=anHasRows(ai)?ai.models:0;
  const bad=all.filter(x=>(x.status==="failed"||x.status==="skipped")&&x.words);const failed=!running&&scanSt?.status==="failed";
  if(!queued&&n<=0&&!bad.length&&!failed)return null;
  return(<div style={{display:"flex",flexDirection:"column",gap:5,marginBottom:12}}>
    {failed&&scanSt&&<ScanFailed st={scanSt}/>}
    {queued?<span style={{alignSelf:"flex-start",fontSize:11,color:C.acc,display:"inline-flex",alignItems:"center",gap:5}}><span style={{width:10,height:10,border:"2px solid rgba(91,157,255,0.3)",borderTopColor:C.acc,borderRadius:"50%",display:"inline-block",animation:"spin 0.8s linear infinite"}}/>Scanning…</span>
      :n>0&&<span style={{alignSelf:"flex-start",fontSize:11.5,fontWeight:600,color:C.teal,background:"rgba(45,212,191,0.12)",border:"1px solid rgba(45,212,191,0.35)",borderRadius:6,padding:"3px 9px"}}>AI · {n}</span>}
    {bad.map(x=><div key={x.analyser} style={{fontSize:11.5,color:C.tt}}><span style={{color:x.status==="failed"?C.dng:C.kev}}>{anLabel(x.analyser)} {x.status}:</span> {x.words}</div>)}
  </div>);
}
// The newest scan of a target failed: the connector's reason (secrets already removed by it, CC-108).
function ScanFailed({st}:{st:AnStatus}){
  return(<div data-testid="scan-target-failed" role="status" style={{fontSize:12,color:C.dng,marginTop:3,overflowWrap:"anywhere"}}>Scan failed: {st.words||"no reason given"}</div>);
}
// Uploaded SBOMs, one per stream target of the SBOM scans connection (platform custom-connectors.md
// "The SBOM app's Add SBOM", CC-122). A member the app lets change its connections (the app's Admin,
// Developer, or Change on connections: useCanManageConnections) sees every target
// whose address is an SBOM file, with Run scan, Remove when it may also read and delete the
// hand-added packages (mayRemove, T1913), and Add SBOM; everyone else sees the SBOMs
// the scan rows name. An id with rows and no target lost its target (removed on the connection's
// Streams list, or a Remove whose findings are still going): Remove there deletes its rows and the
// packages added to it by hand (removeTarget; no target to remove, T1944). An id left only by its
// hand-added packages (a delete of them refused after the remove, T1935) is listed too, from the
// hand-added packages' sbom: source_urls; its Remove is that rows-only one, then them. The targets
// and those source_urls are read side by side, each kept from its own answer (T1941).
// A Remove answered before its findings went (rows_pending) is kept in sessionStorage for ten
// minutes, so the card says "still being removed" meanwhile in that tab (platform custom-connectors.md "The
// SBOM app's Add SBOM", T1898; removeSbom). The edge's words are shown as they come. The Repositories
// filter hides the list but keeps it mounted, so its count stays the one count (T1916).
// A card whose newest `ok` or `failed` scan row (by its id, any file name) is failed says why; while a scan
// runs it reads "Scanning…" instead (decision 0006).
function tabStore(){try{return sessionStorage;}catch{return null;}}
// "scanned <local date and time>": scan_at as seconds or milliseconds since the epoch (as lastScanAt reads
// it) or an ISO time; it was printed raw ("scanned 1797937796683"). The line keeps starting with "scanned".
function scannedWords(raw:string){const n=Number(raw);const ts=raw?(n?(n<1e12?n*1000:n):Date.parse(raw)):NaN;return isFinite(ts)&&ts>0?`scanned ${new Date(ts).toLocaleString()}`:"scanned";}
function SbomTargets({natsClient,sbomScans,scanRows,metaByScan,onSelect,onCount,onRemoved,cardCtx}:{cardCtx:CardCtx;onRemoved:(gone?:string)=>void;natsClient:any;sbomScans:string[];scanRows:Record<string,AnStatus>;metaByScan:Record<string,MetaRow>;onSelect:(s:string)=>void;onCount:(n:number)=>void;}){
  const manager=useCanManageConnections()===true;
  const access=useAppAccessInfo();const verbsOf=(ts:string)=>access?entityVerbs(access.grants,ts):"CRED";const canRemove=mayRemove(manager,verbsOf); // no access info: a host that gives none (useAppAccessInfo)
  const[targets,setTargets]=useState<Target[]>([]);const[err,setErr]=useState("");const[busy,setBusy]=useState("");
  const[hand,setHand]=useState<string[]>([]);const limit=useRef(0);
  // said: words to keep above any read error (a gone Remove's, T1941), never hidden by a reload; the hand-added sources only for a role that reads manual packages (T2029).
  const load=async(said="")=>{if(!manager||!natsClient)return;
    const[t,h]=await Promise.allSettled([readTargets(natsClient),handAddedSbomSourcesFor(natsClient,verbsOf)]);
    if(t.status==="fulfilled"){setTargets(t.value.targets);limit.current=t.value.timeoutSec;}if(h.status==="fulfilled")setHand(h.value);
    setErr([said,...[t,h].map(x=>x.status==="rejected"?String(x.reason?.message||x.reason):"")].filter(Boolean).join("\n"));};
  useEffect(()=>{load();},[natsClient,manager]);
  const rows=useMemo(()=>{const m:Record<string,{file:string;at:string;src:string}>={};for(const su of sbomScans){const sb=sbomSource(su);if(!sb)continue;const at=String(metaByScan[su]?.scan_at||"");if(!m[sb.id]||at>m[sb.id].at)m[sb.id]={file:sb.file,at,src:su};}return m;},[sbomScans,metaByScan]);
  const mine=targets.filter(t=>t.address?.url_type==="sbom");
  const handFile=useMemo(()=>{const m:Record<string,string>={};for(const su of hand){const sb=sbomSource(su);if(sb)m[sb.id]=sb.file;}return m;},[hand]);
  const ids=uploadedSbomIds(manager?mine.map(t=>t.id):[],manager?[...sbomScans,...hand]:sbomScans);
  useEffect(()=>{onCount(ids.length);},[ids.length]);
  const[note,setNote]=useState("");const pending=removing(tabStore());const later=useRef<ReturnType<typeof setTimeout>|null>(null);
  useEffect(()=>()=>{if(later.current)clearTimeout(later.current);},[]);
  // A card reads "Scanning…" while its scan runs, whoever started it (decision 0006); a forwarded request
  // that times out is still running on the edge.
  const{scanning,begin}=useContext(ScanCtx);
  const scanNow=async(id:string)=>{const started=begin(id,limit.current);setBusy("scan"+id);setErr("");
    try{await runScan(natsClient,id);started();}
    catch(e:any){if(isForwardTimeout(e))started();else setErr(String(e?.message||e));}
    finally{setBusy("");}};
  const remove=async(id:string,name:string)=>{setBusy("remove"+id);setErr("");setNote("");
    try{await removeThenRead(natsClient,id,name,tabStore(),{page:()=>window.location.reload(),error:setErr,rows:onRemoved,lists:load,
      note:n=>{setNote(n);later.current=setTimeout(()=>window.location.reload(),REMOVE_RELOAD_MS);}});}
    finally{setBusy("");}};
  if(ids.length===0&&!manager)return null;
  const btn={fontSize:12,padding:"5px 12px",borderRadius:8,cursor:"pointer",border:`1px solid ${C.bd2}`,background:C.surface2,color:C.tp};
  return(
    <div data-testid="uploaded-sboms" style={{marginTop:28}}>
      <div style={{display:"flex",alignItems:"center",justifyContent:"space-between",gap:8,marginBottom:14}}>
        <span style={{fontSize:15,fontWeight:600,color:C.tp}}>Uploaded SBOMs · {ids.length}</span>
        {manager&&<AddSbom natsClient={natsClient} onSaved={()=>load()}/>}
      </div>
      {err&&<div role="alert" style={{color:C.dng,fontSize:13,marginBottom:10,whiteSpace:"pre-line"}}>{err}</div>}
      {note&&<div role="status" style={{color:C.ts,fontSize:13,marginBottom:10}}>{note}</div>}
      {ids.length===0&&<div style={{color:C.ts,fontSize:13}}>No SBOM uploaded yet.</div>}
      <div style={{display:"grid",gridTemplateColumns:"repeat(3,minmax(0,1fr))",gap:14}}>
        {ids.map(id=>{const t=mine.find(x=>x.id===id);const r=rows[id];const name=t?.address?.document?.name||r?.file||handFile[id]||id;
          const status=r?scannedWords(r.at):t?"not matched yet":"";
          // The SBOM's own lines, under the counts on a scanned SBOM's card, alone on one not scanned yet.
          const own=(<>
            {status&&<div style={{fontSize:12,color:C.ts,marginTop:r?0:4}}>{status}</div>}
            {scanning.has(id)?<div data-testid="sbom-scanning" role="status" style={{fontSize:12,color:C.acc,marginTop:4}}>Scanning…</div>
              :sbomScanFailure(scanRows?.[id])&&<div data-testid="sbom-scan-failed" role="status" style={{fontSize:12,color:C.dng,marginTop:4,overflowWrap:"anywhere"}}>{sbomScanFailure(scanRows?.[id])}</div>}
            {manager&&!t&&<div style={{fontSize:12,color:C.kev,marginTop:4}}>{pending[id]?"still being removed":r?"its target was removed; its findings are still here":"its target was removed; its packages added by hand are still here"}</div>}
            {manager&&(t||canRemove)&&<div style={{display:"flex",gap:8,marginTop:12}}>
              {t&&<button style={btn} disabled={!!busy||scanning.has(id)} onClick={()=>scanNow(id)}>{busy==="scan"+id?"Starting…":"Run scan"}</button>}
              {canRemove&&<button style={{...btn,color:C.dng}} disabled={!!busy} onClick={()=>{if(window.confirm(`Remove ${name}, its findings and the packages added to it by hand?`))remove(id,name);}}>{busy==="remove"+id?"Removing…":"Remove"}</button>}
            </div>}
          </>);
          // Scanned: a repository's card (R-005), its counts read from the newest scan of this SBOM.
          if(r)return(<SourceCard key={id} scan={r.src} ctx={cardCtx} onSelect={onSelect} sbom={{name}} testId={`sbom-target-${id}`}>{own}</SourceCard>);
          return(<div key={id} data-testid={`sbom-target-${id}`} style={{background:C.surface,border:`1px solid ${C.bd}`,borderRadius:12,padding:16}}>
            <div style={{fontSize:14,fontWeight:600,color:C.tp,wordBreak:"break-all"}}>{name}</div>
            {own}
          </div>);})}
      </div>
      {showRemoveRoles(manager,canRemove,ids.length)&&<div data-testid="uploaded-sboms-remove-roles" style={{color:C.tt,fontSize:12,marginTop:10}}>{REMOVE_ROLES}</div>}
    </div>
  );
}

// Add SBOM: the file goes up in parts as the console's Streams form sends it, then one save makes
// the target. The upload's rules (given back on Cancel or another file, never while a Save holds it;
// a used-up upload sent again; a Save with no answer looked for) are AddSbomFlow's (T1898, T1917).
// On Add SBOM's own page (standing, T2020) the form is open from the start, and Cancel gives the
// upload back and opens it empty again (a new file input) instead of closing it, and shows a late
// Save's notice (late) above the empty form.
function AddSbom({natsClient,onSaved,standing}:{natsClient:any;onSaved:(late:boolean)=>void;standing?:boolean}){
  const saved=useRef(onSaved);saved.current=onSaved;const{begin}=useContext(ScanCtx);
  const limit=useRef(0);useEffect(()=>{readTargets(natsClient).then(x=>{limit.current=x.timeoutSec;},()=>{/* the usual limit */});},[natsClient]);
  const[st,setSt]=useState<AddSbomState>(()=>({open:false,file:null,upload:"",sent:0,err:"",saving:false,late:"",refused:0}));
  const flow=useRef<AddSbomFlow|null>(null);if(!flow.current)flow.current=new AddSbomFlow(natsClient,setSt,(late,id)=>{if(id)begin(id,limit.current)();saved.current(late);});
  const f=flow.current;
  useEffect(()=>()=>f.dispose(),[f]);
  useEffect(()=>{if(standing)f.open();},[f,standing]);
  const[fresh,setFresh]=useState(0);
  const{open,file,upload,sent,err,saving,late,refused}=st;
  // A refusal of the file itself let it go (T1914): the box is emptied, so Save stays off and the same file can be chosen again.
  useEffect(()=>{if(refused)setFresh(n=>n+1);},[refused]);
  const pick=(x:File|null)=>{void f.pick(x);};const save=()=>{void f.save();};const close=()=>{f.cancel();if(standing){f.open();setFresh(n=>n+1);}};
  const btn={fontSize:12.5,padding:"6px 14px",borderRadius:8,cursor:"pointer",border:`1px solid ${C.acc}`,background:"rgba(91,157,255,0.14)",color:C.acc};
  if(!open)return standing?null:<button style={btn} onClick={()=>f.open()}>Add SBOM</button>;
  return(<>
    {standing&&late&&<div role="status" data-testid="addsbom-late" style={{fontSize:12.5,color:C.ts,marginBottom:10}}>{late}</div>}
    <div role="dialog" aria-label="Add SBOM" style={{display:"flex",alignItems:"center",gap:8,flexWrap:"wrap",background:C.surface,border:`1px solid ${C.bd2}`,borderRadius:10,padding:"8px 12px"}}>
      <input key={fresh} aria-label="SBOM file" type="file" disabled={saving} accept={SBOM_ACCEPT} onChange={e=>pick(e.target.files?.[0]||null)} style={{fontSize:12.5,color:C.ts}}/>
      {file&&!upload&&!err&&<span style={{fontSize:12,color:C.ts}}>Uploading… {Math.round(100*sent/Math.max(1,file.size))}%</span>}
      {err&&<span role="alert" style={{fontSize:12,color:C.dng}}>{err}</span>}
      <button style={btn} disabled={!file||saving||(!upload&&!err)} onClick={save}>{saving?"Saving…":"Save"}</button>
      <button style={{...btn,border:`1px solid ${C.bd2}`,background:C.surface2,color:C.ts}} onClick={close}>Cancel</button>
    </div>
  </>);
}

function RepoList({natsClient,scanNames:allScans,pkgs,vulns,metaByScan,onSelect,connected,kev7Lookup,enisaLookup,epssLookup,analysers,onAddRepo,exWait,onRemoved,arriving}:{arriving:Record<string,MetaRow>;exWait:string;onRemoved:(gone?:string)=>void;onAddRepo:()=>void;scanNames:string[];pkgs:PkgRow[];vulns:VulnRow[];metaByScan:Record<string,MetaRow>;onSelect:(s:string)=>void;connected:boolean;kev7Lookup:Record<string,Kev7Row>;enisaLookup:Record<string,EnisaRow>;epssLookup:Record<string,EpssRow>;analysers:AnalyserData;natsClient:any;}){
  const scanNames=useMemo(()=>allScans.filter(s=>!s.startsWith("sbom:")),[allScans]);const sbomScans=useMemo(()=>allScans.filter(s=>s.startsWith("sbom:")),[allScans]);
  // Uploaded SBOMs are counted, not rows: the list's entries (one per target id), else the distinct
  // ids the scan rows name (T1898).
  const[listed,setListed]=useState<number|null>(null);
  const sbomCount=listed??uploadedSbomIds([],sbomScans).length;const upCount=sbomCount;
  const [query,setQuery]=useState("");
  const pkgIdToScan=useMemo(()=>{const m:Record<string,string>={};for(const p of pkgs)if(p.pkg_id&&p.source_url)m[p.pkg_id]=p.source_url;return m;},[pkgs]);
  const scanVulnCounts=useMemo(()=>{const m:Record<string,SevCounts>={};for(const v of vulns){const s=v.source_url||pkgIdToScan[v.pkg_id||""];if(!s)continue;const k=sevOf(v);m[s]=m[s]||{};m[s][k]=(m[s][k]||0)+1;}return m;},[vulns,pkgIdToScan]);
  const cardCtx=useMemo<CardCtx>(()=>({pkgs,vulns,metaByScan,scanVulnCounts,pkgIdToScan,exWait,kev7Lookup,enisaLookup,epssLookup,analysers}),[pkgs,vulns,metaByScan,scanVulnCounts,pkgIdToScan,exWait,kev7Lookup,enisaLookup,epssLookup,analysers]);
  const [srcFilter,setSrcFilter]=useState<"all"|"repos"|"uploaded">("all");
  // Repositories whose first scan is not all in yet: a card with "Scanning…" in place of the counts, in no count.
  const firstScans=useMemo(()=>Object.keys(arriving).filter(s=>!s.startsWith("sbom:")).sort(),[arriving]);
  const firstCtx=useMemo<CardCtx>(()=>({...cardCtx,metaByScan:arriving}),[cardCtx,arriving]);
  const access=useCanManageConnections();const read=useScanTargets(natsClient,access===true);
  // The list is not shown when the member may not change connections or the read failed: both say the unlisted line.
  const listNotice=addRepoNotice(access,read.targets?"":read.refused);
  const noScans=sourcesNoScansLine({connected,scanned:scanNames.length+firstScans.length,uploadedOnly:srcFilter==="uploaded",targets:listNotice?null:read.targets?read.targets.length:null,refused:listNotice==="roles"||listNotice==="error"});
  const matches=useCallback((s:string)=>{const q=query.trim().toLowerCase();const u=metaByScan[s]?.source_url||s;return !q||shortUrl(u).toLowerCase().includes(q)||repoName(u).toLowerCase().includes(q)||s.toLowerCase().includes(q);},[query,metaByScan]);
  const visibleScans=useMemo(()=>scanNames.filter(matches),[scanNames,matches]);
  return(
    <div>
      <div style={{display:"flex",alignItems:"flex-end",justifyContent:"space-between",gap:12,marginBottom:20,flexWrap:"wrap"}}>
        <div><div style={{fontSize:22,fontWeight:700,color:C.tp,marginBottom:4}}>Sources</div><div style={{fontSize:13,color:C.tt}}>{connected?`${scanNames.length} repositories · ${upCount} uploaded SBOMs`:"Connecting…"}</div></div>
        <div style={{display:"flex",alignItems:"center",gap:8,background:C.surface,border:`1px solid ${C.bd}`,borderRadius:10,padding:"8px 12px",minWidth:220}}>
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke={C.tt} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" style={{flexShrink:0}}><circle cx="11" cy="11" r="8"/><path d="M21 21l-4.3-4.3"/></svg>
          <input value={query} onChange={e=>setQuery(e.target.value)} placeholder="Filter sources…" style={{border:"none",outline:"none",fontSize:13,color:C.tp,background:"transparent",width:"100%"}}/>
          {query&&<svg onClick={()=>setQuery("")} width="15" height="15" viewBox="0 0 24 24" fill="none" stroke={C.tt} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" style={{flexShrink:0,cursor:"pointer"}}><path d="M18 6L6 18M6 6l12 12"/></svg>}
        </div>
      </div>
      {srcFilter!=="uploaded"&&<ScanTargets natsClient={natsClient} read={read} access={access} metaByScan={metaByScan} scans={analysers.scans} onAddRepo={onAddRepo}/>}
      <div style={{display:"flex",gap:8,marginBottom:18,flexWrap:"wrap"}}>{(([["all","All",scanNames.length+upCount],["repos","Repositories",scanNames.length],["uploaded","Uploaded SBOMs",upCount]]) as [string,string,number][]).map(([k,lbl,n])=>{const on=srcFilter===k;return(<button key={k} onClick={()=>setSrcFilter(k as any)} style={{fontSize:12.5,padding:"6px 14px",borderRadius:999,cursor:"pointer",border:on?`1px solid ${C.acc}`:`1px solid ${C.bd}`,background:on?"rgba(91,157,255,0.14)":C.surface,color:on?C.acc:C.ts,fontWeight:500}}>{lbl} · {n}</button>);})}</div>
      {noScans&&<div data-testid="sources-no-scans" style={{padding:"40px 0",textAlign:"center",color:C.ts,fontSize:14}}>{noScans}</div>}
      <div style={{display:srcFilter==="uploaded"?"none":"grid",gridTemplateColumns:"repeat(3,minmax(0,1fr))",gap:14}}>
        {visibleScans.map(scan=><SourceCard key={scan} scan={scan} ctx={cardCtx} onSelect={onSelect}/>)}
        {firstScans.filter(matches).map(scan=><SourceCard key={scan} scan={scan} ctx={firstCtx} onSelect={()=>{}} first/>)}
      </div>
      <div style={{display:srcFilter==="repos"?"none":"block"}}><SbomTargets natsClient={natsClient} sbomScans={sbomScans} scanRows={analysers.sbomScans} metaByScan={metaByScan} onSelect={onSelect} onCount={setListed} onRemoved={onRemoved} cardCtx={cardCtx}/></div>
    </div>
  );
}

// What a source's card reads, given once by RepoList to every card: a repository's and, since
// 2026-12-22, a scanned uploaded SBOM's (UploadedSbom.md "A scanned SBOM's card is a repository's card", R-005).
type CardCtx={pkgs:PkgRow[];vulns:VulnRow[];metaByScan:Record<string,MetaRow>;scanVulnCounts:Record<string,SevCounts>;pkgIdToScan:Record<string,string>;exWait:string;kev7Lookup:Record<string,Kev7Row>;enisaLookup:Record<string,EnisaRow>;epssLookup:Record<string,EpssRow>;analysers:AnalyserData;};
// One source's card on Sources. A repository or image card names its URL under the GitHub mark; an
// uploaded SBOM's (sbom) names its file under a document mark, has no analyser line (no code is
// scanned), and takes its own lines and buttons as `children`, whose clicks do not open the detail view.
function SourceCard({scan,ctx,onSelect,sbom,testId,children,first=false}:{first?:boolean;scan:string;ctx:CardCtx;onSelect:(s:string)=>void;sbom?:{name:string};testId?:string;children?:React.ReactNode;}){
          const{pkgs,vulns,metaByScan,scanVulnCounts,pkgIdToScan,exWait,kev7Lookup,enisaLookup,epssLookup,analysers}=ctx;
          const myPkgs=pkgs.filter(p=>p.source_url===scan);const typeBreakdown:Record<string,number>={};for(const p of myPkgs){const t=p.type||"unknown";typeBreakdown[t]=(typeBreakdown[t]??0)+1;}
          const topTypes=Object.entries(typeBreakdown).sort((a,b)=>b[1]-a[1]).slice(0,4);const scanMeta=metaByScan[scan];const url=scanMeta?.source_url||scan;const urlType=scanMeta?.url_type||"";
          const manualPkgCount=myPkgs.filter((p:any)=>String(p.pkg_id||"").startsWith("manual:")).length;const totalRels=scanMeta?.total_rels?Number(scanMeta.total_rels):0;
          const sevCounts2=scanVulnCounts[scan]||{};const liveVulnCount=SEV_ORDER.reduce((a,k)=>a+(sevCounts2[k]||0),0);
          const expectedPkgs=scanMeta?.total_packages?Number(scanMeta.total_packages):0;const expectedVulns=scanMeta?.total_vulns?Number(scanMeta.total_vulns):0;const manualVulnCount=vulns.filter((v:any)=>String(v.pkg_id||"").startsWith("manual:")&&((v.source_url||pkgIdToScan[v.pkg_id||""])===scan)).length;// The Metadata row's own totals, one row written once: never 0 packages beside the vulnerabilities of a late table (decision 0006).
          const total=Math.max(myPkgs.length,expectedPkgs+manualPkgCount),totalVulns2=Math.max(liveVulnCount,expectedVulns+manualVulnCount);const running=useContext(ScanCtx).scanning.has(srcKey(url||scan));
          const fullyLoaded=!!scanMeta&&!first,partial=!!scanMeta?.partial;const um=notMatchedWords(scanMeta?.vuln_status);
          const scanVulns=vulns.filter(v=>(v.source_url||pkgIdToScan[v.pkg_id||""])===scan);
          // Every CVE behind a row (cvesFrom, R-107, T2302): a GHSA row counts as its CVE, a CVE in two rows once.
          const scanEx=exploitedCves(scanVulns,kev7Lookup,enisaLookup);
          const kevCount2=myPkgs.length>0?scanEx.listed.size:0;
          // No count or "none known-exploited" while CISA KEV or ENISA EUVD is unavailable or unchecked, where one would show and the source has a CVE (R-108, T2212).
          const exLine=cardExploited({loaded:fullyLoaded,partial,wait:!!exWait,listed:kevCount2,cves:scanEx.cves.size,unmatched:!!um});
          const likely2=fullyLoaded?likelyExploitedCount(scanVulns,epssLookup,kev7Lookup,enisaLookup):0;
          // CI-workflow findings of this source (R-112), shown in brackets after the vulns count.
          const myPkgById:Record<string,PkgRow>={};for(const p of myPkgs)if(p.pkg_id)myPkgById[p.pkg_id]=p;
          const ci2=ciCounts(scanVulns,myPkgById);
          return(
            <div data-testid={testId||"source-card"} onClick={first?undefined:()=>onSelect(scan)} style={{background:C.surface,border:`1px solid ${C.bd}`,borderRadius:14,padding:18,cursor:first?"default":"pointer",transition:"box-shadow 0.15s,border-color 0.15s,transform 0.1s"}} onMouseEnter={e=>{const t=e.currentTarget as HTMLDivElement;t.style.borderColor=C.acc;t.style.boxShadow="0 0 0 1px "+C.acc+",0 8px 24px rgba(0,0,0,0.45)";t.style.transform="translateY(-1px)";}} onMouseLeave={e=>{const t=e.currentTarget as HTMLDivElement;t.style.borderColor=C.bd;t.style.boxShadow="none";t.style.transform="none";}}>
              <div style={{display:"flex",alignItems:"flex-start",justifyContent:"space-between",marginBottom:11,gap:12}}>
                <div style={{display:"flex",alignItems:"flex-start",gap:11,minWidth:0,flex:1}}>
                  {sbom?<svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke={C.ts} strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" style={{display:"block",flexShrink:0,marginTop:1}}><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M8 13h8M8 17h6"/></svg>
                  :<svg width="21" height="21" viewBox="0 0 24 24" fill={C.ts} xmlns="http://www.w3.org/2000/svg" style={{display:"block",flexShrink:0,marginTop:1}}><path d="M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61-.546-1.385-1.335-1.755-1.335-1.755-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23.96-.267 1.98-.4 3-.405 1.02.005 2.04.138 3 .405 2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12"/></svg>
                  }<div style={{minWidth:0,flex:1}}><div style={{fontSize:14,color:C.tp,fontWeight:500,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap",fontFamily:"ui-monospace,SFMono-Regular,Menlo,monospace"}} title={sbom?sbom.name:url}>{sbom?sbom.name:(shortUrl(url)||scan||"—")}</div><span style={{fontSize:10,color:C.tt,letterSpacing:"0.06em"}}>{sbom?"SBOM":urlType?urlType.toUpperCase():"GITHUB"}</span></div>
                </div>
                {fullyLoaded?<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke={C.tt} strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" style={{flexShrink:0}}><path d="M9 18l6-6-6-6"/></svg>:<span style={{fontSize:11,color:C.acc,display:"inline-flex",alignItems:"center",gap:5,flexShrink:0}}><span style={{width:12,height:12,border:"2px solid rgba(91,157,255,0.3)",borderTopColor:C.acc,borderRadius:"50%",display:"inline-block",animation:"spin 0.8s linear infinite"}}/>scanning</span>}
              </div>
              {!sbom&&<AnalyserLine st={analysers.status[scan]} scanSt={analysers.scans[scanKey(url||scan)]} running={running&&!first}/>}
              {exLine==="wait"&&<div data-testid="card-exploited-wait" title={exWait} style={{display:"flex",alignItems:"center",gap:7,background:"rgba(251,146,60,0.06)",border:`1px solid ${C.bd}`,borderRadius:8,padding:"7px 10px",marginBottom:12}}><FlameIcon size={15} color={C.tt}/><span style={{fontSize:12,color:C.tt}}>… actively exploited</span></div>}
              {exLine==="count"&&<div style={{display:"flex",alignItems:"center",gap:7,background:"rgba(251,146,60,0.12)",border:"1px solid rgba(251,146,60,0.3)",borderRadius:8,padding:"7px 10px",marginBottom:12,animation:"dkglow 2.4s ease infinite"}}><FlameIcon size={15} color={C.kev}/><span style={{fontSize:12,color:"#fdba74",fontWeight:500}}>{kevCount2} actively exploited</span><LikelyTag n={likely2}/></div>}
              {exLine==="clear"&&<div style={{display:"flex",alignItems:"center",gap:7,background:"rgba(52,211,153,0.08)",border:"1px solid rgba(52,211,153,0.2)",borderRadius:8,padding:"7px 10px",marginBottom:12}}><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke={C.ok} strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg><span style={{fontSize:12,color:"#6ee7b7"}}>none known-exploited</span><LikelyTag n={likely2}/></div>}
              {first?<div style={{fontSize:12,color:C.ts,marginBottom:12}}>Scanning…</div>:<div style={{fontSize:12,color:C.ts,marginBottom:12}}>{total} packages{manualPkgCount>0?` (${manualPkgCount} manual)`:""} · {totalRels} rels · <span title={um||undefined} style={{color:totalVulns2>0?C.dng:C.ts,fontWeight:500}}>{um?"vulnerabilities not matched yet":`${totalVulns2} vulns`}</span>{ci2.ci>0&&<span title={CI_COUNT_EXPLAIN}>{` (${ci2.ci} in CI workflows${ci2.nested?` · ${ci2.nested} not run in this repo`:""})`}</span>}</div>}
              {fullyLoaded?(<><div style={{borderTop:`1px solid ${C.bd}`,paddingTop:12,marginBottom:12}}><div style={{fontSize:10,color:C.tt,letterSpacing:"0.08em",marginBottom:9}}>VULNERABILITIES</div><div style={{display:"flex",flexWrap:"wrap",gap:6}}>{cardNoClean(partial,liveVulnCount)?<div style={{fontSize:13,color:C.tt}}>—</div>:<SevBadges counts={sevCounts2} unmatched={um}/>}</div></div><div style={{borderTop:`1px solid ${C.bd}`,paddingTop:12}}><div style={{fontSize:10,color:C.tt,letterSpacing:"0.08em",marginBottom:9}}>PACKAGE TYPES</div>{topTypes.length===0?<div style={{fontSize:13,color:C.tt}}>—</div>:<div style={{display:"flex",flexWrap:"wrap",gap:6}}>{topTypes.map(([t,n])=>{const col=typeColor(t);return<span key={t} style={{background:col+"22",color:col,border:"1px solid "+col+"44",borderRadius:6,padding:"4px 10px",fontSize:12,fontWeight:500,display:"inline-flex",alignItems:"center",gap:6}}><EcoIcon type={t} size={13} color={col}/>{t} <span style={{opacity:0.7}}>· {n}</span></span>;})}{Object.keys(typeBreakdown).length>4&&<span style={{color:C.ts,fontSize:12,padding:"4px 4px"}}>+{Object.keys(typeBreakdown).length-4} more</span>}</div>}</div></>):(<div style={{borderTop:`1px solid ${C.bd}`,paddingTop:12}}><div style={{fontSize:10,color:C.tt,letterSpacing:"0.08em",marginBottom:10}}>STREAMING SCAN DATA</div><div style={{display:"flex",flexDirection:"column",gap:9}}><div style={{position:"relative",height:6,borderRadius:3,background:"rgba(148,163,184,0.12)",overflow:"hidden"}}><span style={{position:"absolute",top:0,height:"100%",width:"40%",borderRadius:3,background:C.acc,animation:"dkslide 1.3s ease-in-out infinite"}}/></div><div style={{height:6,width:"60%",borderRadius:3,background:"rgba(148,163,184,0.12)"}}/></div></div>)}
              {children&&<div onClick={e=>e.stopPropagation()} style={{marginTop:12,cursor:"default"}}>{children}</div>}
              {!first&&<div style={{marginTop:14,paddingTop:12,borderTop:`1px solid ${C.bd}`,display:"flex",justifyContent:"flex-end"}}><span style={{fontSize:13,color:C.acc,fontWeight:500}}>View SBOM tree ›</span></div>}
            </div>
          );
}

// ── Tree ──────────────────────────────────────────────────────────
type TreeNode={id:string;label:string;sublabel?:string;count?:number;kind:"root"|"type"|"package"|"vuln";color?:string;pkg?:PkgRow;vuln?:VulnRow;sevCounts?:SevCounts;children:TreeNode[];};
function TreeRow({node,depth,expanded,toggle}:{node:TreeNode;depth:number;expanded:Set<string>;toggle:(id:string)=>void;}){
  const open=expanded.has(node.id);const hasChildren=node.children.length>0;const indent=depth*28;const[hover,setHover]=useState(false);
  const isRoot=node.kind==="root",isType=node.kind==="type",isPkg=node.kind==="package",isVuln=node.kind==="vuln";
  const sev=isVuln?sevOf(node.vuln):"unknown";const sevSty=isVuln?SEV_STYLE[sev]:null;
  const rowBg=isType?(node.color?node.color+"14":C.surface2):isRoot?C.surface2:isVuln?(sevSty?.fill)||C.surface:hover?"rgba(148,163,184,0.06)":C.surface;
  const padY=isType?12:isRoot?14:isVuln?9:10;const fontSize=isRoot?15:isType?14:isVuln?12.5:13.5;const elbowLeft=depth>0?16+(depth-1)*28+9:0;
  return(<><div onClick={()=>hasChildren&&toggle(node.id)} onMouseEnter={()=>(isPkg||isVuln)&&setHover(true)} onMouseLeave={()=>(isPkg||isVuln)&&setHover(false)} style={{display:"flex",alignItems:"center",gap:12,padding:`${padY}px 16px`,paddingLeft:16+indent,borderBottom:`1px solid ${C.bd}`,background:rowBg,cursor:hasChildren?"pointer":"default",fontSize,fontWeight:isRoot?600:isType?600:500,position:"relative",transition:"background 0.12s",minHeight:isType?44:isRoot?50:isVuln?36:40}}>
    {depth>0&&Array.from({length:depth}).map((_,i)=><span key={i} aria-hidden style={{position:"absolute",left:16+i*28+9,top:0,bottom:0,width:1.5,background:"rgba(148,163,184,0.2)"}}/>)}
    {depth>0&&<span aria-hidden style={{position:"absolute",left:elbowLeft,top:"50%",width:12,height:1.5,background:"rgba(148,163,184,0.2)"}}/>}
    <span style={{display:"inline-flex",width:18,justifyContent:"center",color:isVuln?sevSty?.text:C.ts,flexShrink:0,position:"relative",zIndex:1}}>{hasChildren?<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" style={{transform:open?"rotate(90deg)":"none",transition:"transform 0.15s"}}><path d="M9 18l6-6-6-6"/></svg>:isVuln?<span style={{width:6,height:6,borderRadius:"50%",background:sevSty?.dot,display:"inline-block"}}/>:<span style={{width:6,height:6,borderRadius:"50%",background:C.tt,display:"inline-block"}}/>}</span>
    {isType&&<span style={{flexShrink:0,color:node.color}}><EcoIcon type={node.label} size={20} color={node.color}/></span>}
    {isPkg&&<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke={C.ts} strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" style={{flexShrink:0}}><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><path d="M3.3 7L12 12l8.7-5M12 22V12"/></svg>}
    {isVuln&&<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke={sevSty?.text} strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" style={{flexShrink:0}}><path d="M9 9V5a3 3 0 0 1 6 0v4"/><rect x="6" y="9" width="12" height="11" rx="2"/><path d="M2 13h4M18 13h4M2 17h4M18 17h4M2 9h2M20 9h2"/></svg>}
    {isRoot&&<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke={C.acc} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" style={{flexShrink:0}}><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>}
    <span style={{color:isVuln?(sevSty?.text||C.tp):C.tp,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap",fontFamily:isVuln?"ui-monospace,SFMono-Regular,Menlo,monospace":undefined}}>{node.label}</span>
    {isPkg&&node.sublabel&&<span style={{background:C.surface2,color:C.ts,fontSize:11,fontWeight:500,padding:"2px 7px",borderRadius:4,fontFamily:"ui-monospace,SFMono-Regular,Menlo,monospace",flexShrink:0}}>{node.sublabel}</span>}
    {isVuln&&sevSty&&<><span style={{background:sevSty.solid,color:sevSty.solidText,fontSize:10,fontWeight:600,padding:"2px 7px",borderRadius:4,flexShrink:0,letterSpacing:"0.03em"}}>{sevSty.label}{node.vuln?.score?" · "+node.vuln.score:""}</span>{node.vuln?.fixed_version&&<span style={{background:"rgba(52,211,153,0.12)",color:"#6ee7b7",fontSize:10,fontWeight:500,padding:"2px 7px",borderRadius:4,fontFamily:"ui-monospace,SFMono-Regular,Menlo,monospace",flexShrink:0}}>fix: {node.vuln.fixed_version}</span>}{node.vuln?.description&&<span style={{color:C.tt,fontSize:12,fontWeight:400,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap",minWidth:0,flex:1}} title={node.vuln.description}>{node.vuln.description}</span>}</>}
    {isRoot&&node.sublabel&&<span style={{color:C.tt,fontSize:12,fontWeight:400}}>{node.sublabel}</span>}
    {isPkg&&node.sevCounts&&<span style={{marginLeft:"auto",display:"flex",gap:5,flexShrink:0}}><SevBadges counts={node.sevCounts} compact/></span>}
    {(isType||isRoot)&&typeof node.count==="number"&&<span style={{marginLeft:"auto",fontSize:isType?12:11,color:isType&&node.color?node.color:C.ts,background:isType&&node.color?node.color+"22":C.surface2,border:isType&&node.color?`1px solid ${node.color}44`:"1px solid transparent",borderRadius:12,padding:isType?"3px 11px":"2px 9px",fontWeight:600,flexShrink:0,fontVariantNumeric:"tabular-nums"}}>{node.count}</span>}
  </div>{open&&node.children.map(c=><TreeRow key={c.id} node={c} depth={depth+1} expanded={expanded} toggle={toggle}/>)}</>);
}

// ── Repo Detail ───────────────────────────────────────────────────
// The header clock ticks every second. Held as state on the App root it re-rendered
// the whole tree — including vulnerability tables of up to 5,000 rows — 60 times a
// minute whether or not any data changed. Isolated here so a tick repaints this text
// node and nothing else.
function LiveClock({connected}:{connected:boolean}){
  const[now,setNow]=useState(()=>fmtTime(Date.now()));
  useEffect(()=>{const id=setInterval(()=>setNow(fmtTime(Date.now())),1000);return()=>clearInterval(id);},[]);
  return <>{connected?`Live · ${now}`:"connecting…"}</>;
}

let _manualRefresh:(()=>void)|null=null;let _matchFindings:Record<string,any[]>={};let _matchEnrich:{epss:Record<string,any>;kev:Record<string,any>;enisa:Record<string,any>}={epss:{},kev:{},enisa:{}};
// ── Analyser views (AnalyserResult) ───────────────────────────────
// Shared by RepoDetail's AI / Python usage / Ansible tabs and the AI Models page.
const anTh:React.CSSProperties={textAlign:"left",padding:"10px 14px",color:C.ts,fontWeight:500,fontSize:12};
const anTd:React.CSSProperties={padding:"9px 14px",color:C.tp,verticalAlign:"top"};
const anEmpty=(msg:string)=><div style={{padding:"28px 0",textAlign:"center",color:C.ts,fontSize:13.5}}>{msg}</div>;
const anHead=(t:string)=><div style={{fontSize:10,color:C.tt,letterSpacing:"0.08em",padding:"16px 14px 6px"}}>{t}</div>;
const pct=(c:number)=>Math.round((c||0)*100)+"%";
function SevTag({s}:{s:string}){const k=sevKey(s);const st=SEV_STYLE[k];return<span style={{background:st.fill,color:st.text,fontSize:10.5,fontWeight:600,padding:"2px 7px",borderRadius:5,whiteSpace:"nowrap"}}>{st.label}</span>;}
// The latest run decides the tab: no status row (or off) = not chosen; failed/skipped = its words above the rows that remain.
function AnTabBody({st,children}:{st?:AnStatus;children:any}){
  if(!st||st.status==="off")return anEmpty("This analyser was not chosen for this repository.");
  return(<div>
    {st.status==="queued"&&<div style={{fontSize:12,color:C.acc,padding:"12px 14px 0"}}>Scanning… the rows below are from the run before.</div>}
    {(st.status==="failed"||st.status==="skipped")&&<div style={{margin:"12px 14px 0",fontSize:12.5,color:C.ts,background:st.status==="failed"?"rgba(248,113,113,0.08)":"rgba(251,146,60,0.08)",border:`1px solid ${st.status==="failed"?"rgba(248,113,113,0.3)":"rgba(251,146,60,0.3)"}`,borderRadius:8,padding:"9px 12px"}}><span style={{color:st.status==="failed"?C.dng:C.kev,fontWeight:600,textTransform:"capitalize"}}>{st.status}</span>{st.words?": "+st.words:""}</div>}
    {children}
  </div>);
}
function ModelsTable({models,showRepo}:{models:AiModel[];showRepo?:boolean}){
  if(!models.length)return anEmpty("No AI models found.");
  const hdr=[...(showRepo?["Repository"]:[]),"Model","Revision","Licence","Task","Datasets","Completeness",showRepo?"Files":"Missing"];
  return(<table style={{width:"100%",borderCollapse:"collapse",fontSize:13}}><thead><tr style={{borderBottom:`1px solid ${C.bd}`}}>{hdr.map(h=><th key={h} style={anTh}>{h}</th>)}</tr></thead><tbody>{models.map((m,i)=>(
    <tr key={m.scan+"|"+(m.model_id||m.name)+"|"+i} style={{borderBottom:`1px solid ${C.bd}`}}>
      {showRepo&&<td style={{...anTd,color:C.ts}}>{repoName(m.scan)||m.scan}</td>}
      <td style={{...anTd,fontFamily:"ui-monospace,SFMono-Regular,Menlo,monospace"}}>{m.name||m.model_id||"—"}</td>
      <td style={{...anTd,color:C.ts,fontFamily:"ui-monospace,SFMono-Regular,Menlo,monospace",fontSize:12}}>{m.revision?m.revision.slice(0,12):"—"}</td>
      <td style={{...anTd,color:C.ts}}>{m.licence||"—"}</td><td style={{...anTd,color:C.ts}}>{m.task||"—"}</td>
      <td style={{...anTd,color:C.ts}}>{m.datasets.length?m.datasets.join(", "):"—"}</td>
      <td style={{...anTd,color:m.completeness>=0.75?C.ok:m.completeness>=0.4?C.kev:C.dng,fontWeight:600,fontVariantNumeric:"tabular-nums"}}>{pct(m.completeness)}</td>
      <td style={{...anTd,color:C.tt,fontSize:12}}>{(showRepo?m.found_in:m.missing).join(", ")||"—"}</td>
    </tr>))}</tbody></table>);
}
function FindingsTable({findings,showRepo,empty}:{findings:AnFinding[];showRepo?:boolean;empty:string}){
  if(!findings.length)return anEmpty(empty);
  const xs=findings.slice().sort((a,b)=>SEV_ORDER.indexOf(sevKey(a.severity))-SEV_ORDER.indexOf(sevKey(b.severity)));
  return(<table style={{width:"100%",borderCollapse:"collapse",fontSize:13}}><thead><tr style={{borderBottom:`1px solid ${C.bd}`}}>{[...(showRepo?["Repository"]:[]),"Severity","Finding","Subject","Location","Scanner"].map(h=><th key={h} style={anTh}>{h}</th>)}</tr></thead><tbody>{xs.map((f,i)=>(
    <tr key={f.kind+"|"+f.id+"|"+f.location+"|"+i} style={{borderBottom:`1px solid ${C.bd}`}}>
      {showRepo&&<td style={{...anTd,color:C.ts}}>{repoName(f.scan)||f.scan}</td>}
      <td style={anTd}><SevTag s={f.severity}/></td>
      <td style={anTd}><div>{f.link?<a href={f.link} target="_blank" rel="noreferrer" style={{color:C.acc,textDecoration:"none"}}>{f.title||f.id}</a>:(f.title||f.id)}</div>{f.id&&f.title&&<div style={{fontSize:11.5,color:C.tt,fontFamily:"ui-monospace,SFMono-Regular,Menlo,monospace"}}>{f.id}</div>}{f.detail&&<div style={{fontSize:12,color:C.ts,marginTop:3}}>{f.detail}</div>}</td>
      <td style={{...anTd,color:C.ts}}>{f.subject||"—"}</td>
      <td style={{...anTd,color:C.tt,fontSize:12,fontFamily:"ui-monospace,SFMono-Regular,Menlo,monospace",wordBreak:"break-all"}}>{f.location||"—"}</td>
      <td style={{...anTd,color:C.tt,fontSize:12}}>{f.scanner||"—"}</td>
    </tr>))}</tbody></table>);
}
const USAGES=["used","unused","not-checked","stdlib"] as const;
function UsageTable({rows}:{rows:PyUsage[]}){
  const [u,setU]=useState<string>("all");
  const n:Record<string,number>={};for(const r of rows)n[r.usage]=(n[r.usage]||0)+1;
  const xs=u==="all"?rows:rows.filter(r=>r.usage===u);
  return(<div>
    <div style={{display:"flex",gap:6,flexWrap:"wrap",padding:"12px 14px 4px"}}>{(["all",...USAGES] as string[]).map(k=>{const on=u===k;return<button key={k} onClick={()=>setU(k)} style={{...btnSmall,background:on?"rgba(91,157,255,0.14)":C.surface,color:on?C.acc:C.ts,borderColor:on?C.acc:C.bd}}>{k} · {k==="all"?rows.length:(n[k]||0)}</button>;})}</div>
    {!xs.length?anEmpty(rows.length?"No packages match the filter.":"No Python packages found."):<table style={{width:"100%",borderCollapse:"collapse",fontSize:13}}><thead><tr style={{borderBottom:`1px solid ${C.bd}`}}>{["Package","Version","Usage","Why"].map(h=><th key={h} style={anTh}>{h}</th>)}</tr></thead><tbody>{xs.map((r,i)=>(
      <tr key={(r.package_id||r.name)+"|"+i} style={{borderBottom:`1px solid ${C.bd}`}}><td style={{...anTd,fontFamily:"ui-monospace,SFMono-Regular,Menlo,monospace"}}>{r.name||r.package_id||"—"}</td><td style={{...anTd,color:C.ts}}>{r.version||"—"}</td><td style={{...anTd,color:r.usage==="used"?C.ok:r.usage==="unused"?C.kev:C.ts}}>{r.usage||"—"}</td><td style={{...anTd,color:C.tt,fontSize:12}}>{r.words||"—"}</td></tr>))}</tbody></table>}
  </div>);
}
function AnsibleTable({deps}:{deps:AnsibleDep[]}){
  if(!deps.length)return anEmpty("No Ansible modules found.");
  return(<table style={{width:"100%",borderCollapse:"collapse",fontSize:13}}><thead><tr style={{borderBottom:`1px solid ${C.bd}`}}>{["Module","Depends on","Kind","Where"].map(h=><th key={h} style={anTh}>{h}</th>)}</tr></thead><tbody>{deps.map((d,i)=>(
    <tr key={d.module+"|"+d.depends_on+"|"+i} style={{borderBottom:`1px solid ${C.bd}`}}><td style={{...anTd,fontFamily:"ui-monospace,SFMono-Regular,Menlo,monospace"}}>{d.module||"—"}</td><td style={{...anTd,color:C.ts}}>{d.depends_on||"—"}</td><td style={{...anTd,color:C.ts}}>{d.kind||"—"}</td><td style={{...anTd,color:C.tt,fontSize:12,fontFamily:"ui-monospace,SFMono-Regular,Menlo,monospace",wordBreak:"break-all"}}>{d.where.join(", ")||"—"}</td></tr>))}</tbody></table>);
}
// ?nav=ai-models — every model of every repository, then the AI model findings, filtered by repository.
function AiModelsPage({analysers}:{analysers:AnalyserData}){
  const [repo,setRepo]=useState("all");
  const repos=useMemo(()=>Array.from(new Set([...analysers.models.map(m=>m.scan),...analysers.aiFindings.map(f=>f.scan)])).sort(),[analysers]);
  const models=repo==="all"?analysers.models:analysers.models.filter(m=>m.scan===repo);
  const findings=repo==="all"?analysers.aiFindings:analysers.aiFindings.filter(f=>f.scan===repo);
  return(<div>
    <div style={{display:"flex",alignItems:"flex-end",justifyContent:"space-between",gap:12,marginBottom:20,flexWrap:"wrap"}}>
      <div><div style={{fontSize:22,fontWeight:700,color:C.tp,marginBottom:4}}>AI Models</div><div style={{fontSize:13,color:C.tt}}>{models.length} models · {findings.length} findings — from AIBoMGen, run on each repository</div></div>
      <select value={repo} onChange={e=>setRepo(e.target.value)} style={{fontSize:13,padding:"8px 12px",border:`1px solid ${C.bd}`,borderRadius:8,background:C.surface,color:C.tp,outline:"none",minWidth:220}}><option value="all">All repositories</option>{repos.map(r=><option key={r} value={r}>{repoName(r)||r}</option>)}</select>
    </div>
    <div style={{background:C.surface,border:`1px solid ${C.bd}`,borderRadius:14,overflow:"hidden",marginBottom:14}}>{anHead("MODELS")}<ModelsTable models={models} showRepo/></div>
    <div style={{background:C.surface,border:`1px solid ${C.bd}`,borderRadius:14,overflow:"hidden"}}>{anHead("AI MODEL FINDINGS")}<FindingsTable findings={findings} showRepo empty="No AI model findings."/></div>
  </div>);
}

function RepoDetail({scan,onBack,pkgs,rels,vulns,metaByScan,updatedAt,kev7Lookup,enisaLookup,epssLookup,natsClient,analysers,exWait}:{exWait:string;scan:string;onBack:()=>void;pkgs:PkgRow[];rels:RelRow[];vulns:VulnRow[];metaByScan:Record<string,MetaRow>;updatedAt:number;kev7Lookup:Record<string,Kev7Row>;enisaLookup:Record<string,EnisaRow>;epssLookup:Record<string,EpssRow>;natsClient:any;analysers:AnalyserData;}){
  const[openV,setOpenV]=useState<string|null>(null); // which vulnerability row is opened
  const meta=metaByScan[scan]||null;
  const [manualPkgs,setManualPkgs]=useState<PkgRow[]>([]);
  const [manualMsg,setManualMsg]=useState<string>("");
  const [modal,setModal]=useState<{mode:"add"|"edit";pkg_id:string;name:string;version:string;type:string;language:string;location:string}|null>(null);
  const [saving,setSaving]=useState(false);
  const mapManual=(rows:any[]):PkgRow[]=>rows.map(x=>({pkg_id:String(x.pkg_id||""),name:String(x.name||""),version:String(x.version||""),type:String(x.type||""),language:String(x.language||""),location:String(x.location||""),source_url:scan}));
  const loadManual=()=>{natsClient.queryRecords({tablespaceXUID:MANUAL_TS,query:{table:MANUAL_TS,filter:{op:"in",field:"source_url",value:[scan]},limit:2000}}).then((r:any)=>setManualPkgs(mapManual((r?.rows||[]) as any[]))).catch(()=>setManualPkgs([]));};
  // ── Best-effort projection into the graph TableSpace (never breaks the Postgres write) ──
  const GRAPH_TS="tab3a99cf4b2b4be3849fa7ad87d09ae4";const GRAPH_PKGID_TAG="t61474dd45cae4761aac390555dfffce8";const graphXuidCache=useRef<Record<string,string>>({});
  const graphXuidOf=(r:any):string=>String(r?.xuid??r?._xuid??r?._id??r?.node_xuid??"");
  const graphFindXuid=async(pid:string):Promise<string>=>{if(!pid)return "";if(graphXuidCache.current[pid])return graphXuidCache.current[pid];try{const r:any=await natsClient.queryGraphRecords({tablespaceXUID:GRAPH_TS,query:{mode:"flat",fields:["f_t61474dd45cae4761aac390555dfffce8"],first:2000}});const rows=(r?.rows||[]) as any[];const row=rows.find((x:any)=>String(x?.f_t61474dd45cae4761aac390555dfffce8??x?.pkg_id??"")===pid);const xid=row?graphXuidOf(row):"";if(xid)graphXuidCache.current[pid]=xid;return xid;}catch{return "";}};
  const PKG_SCALARS=["f_t61474dd45cae4761aac390555dfffce8","f_tdc526426eca9448aadd710c227984be9","f_td342a97acca0442db35eac43abbbaf77","f_t9b26cf33b73f449cb7380fa3f56dd593","f_tf5a88d0d06ac4d308e287b599b21f4f1","f_t02029b08d8464fe084aa907e2f023f2a","f_tddaac01feeab4a3b8e71824fb5d6a420","f_tf654183945b846caac809afa65b92a51"];
  const graphProject=async(_mode:string,fields:any)=>{try{const gr={pkg_id:fields.pkg_id,name:fields.name,version:fields.version,type:fields.type,language:fields.language,location:fields.location,source_url:fields.source_url,origin:"manual"};const xid=await graphFindXuid(fields.pkg_id);if(xid){await natsClient.editRecord({tablespaceXUID:GRAPH_TS,row:{xuid:xid,...gr},fields:PKG_SCALARS});}else{const res:any=await natsClient.createRecord({tablespaceXUID:GRAPH_TS,row:gr,fields:PKG_SCALARS});const nx=String(res?.xuid??res?.row?.xuid??res?.record?.xuid??res?.data?.xuid??"");if(nx)graphXuidCache.current[fields.pkg_id]=nx;}}catch(e){console.warn("graph projection failed",e);}};
  const graphDelete=async(pid:string)=>{try{const xid=await graphFindXuid(pid);if(xid){await natsClient.deleteRecord({tablespaceXUID:GRAPH_TS,row:{xuid:xid}});delete graphXuidCache.current[pid];}}catch(e){console.warn("graph delete failed",e);}};
  // ── Findings of hand-added packages matched before the SBOM connector (read only) ──
  const VULN_TS="tc63e94fe91e54ec0a1d47e67e0a32705";const VULN_CVE_TAG="tc82efa3fac7943c8a6e09596ef3bc6f5";const AFFECTED_BY_PRED="f_tce2da8886f2549ada558db9349ddc051";
  const vulnXuidCache=useRef<Record<string,string>>({});
  const [findingsByPkg,setFindingsByPkg]=useState<Record<string,any[]>>(_matchFindings);
  const [vulnEnrich,setVulnEnrich]=useState<{epss:Record<string,any>;kev:Record<string,any>;enisa:Record<string,any>}>(_matchEnrich);
  const vulnFindXuid=async(cve:string):Promise<string>=>{if(!cve)return "";if(vulnXuidCache.current[cve])return vulnXuidCache.current[cve];try{const r:any=await natsClient.queryGraphRecords({tablespaceXUID:VULN_TS,query:{mode:"flat",fields:["f_tc82efa3fac7943c8a6e09596ef3bc6f5"],first:5000}});const rows=(r?.rows||[]) as any[];const row=rows.find((x:any)=>String(x?.f_tc82efa3fac7943c8a6e09596ef3bc6f5??x?.cve_id??"")===cve);const xid=row?graphXuidOf(row):"";if(xid)vulnXuidCache.current[cve]=xid;return xid;}catch{return "";}};
  const vulnUpsert=async(f:any):Promise<string>=>{try{const gr={cve_id:f.cve_id,severity:f.severity,cvss_score:f.cvss_score,fixed_version:f.fixed_version,description:f.description,cve_urls:(String(f.cve_urls||"").match(/https?:\/\/[^\s"'\]]+/)?.[0]||String(f.cve_urls||"")),source_url:scan};const xid=await vulnFindXuid(f.cve_id);if(xid){await natsClient.editRecord({tablespaceXUID:VULN_TS,row:{xuid:xid,...gr}});return xid;}const res:any=await natsClient.createRecord({tablespaceXUID:VULN_TS,row:gr});const nx=String(res?.xuid??res?.row?.xuid??res?.record?.xuid??res?.data?.xuid??"");if(nx)vulnXuidCache.current[f.cve_id]=nx;return nx;}catch(e){console.warn("vuln upsert failed",e);return "";}};
  const linkAffectedBy=async(pkgId:string,vulnXuids:string[])=>{try{if(!vulnXuids.length)return;const pkgXuid=await graphFindXuid(pkgId);if(!pkgXuid)return;await natsClient.editRecord({tablespaceXUID:GRAPH_TS,row:{xuid:pkgXuid,affected_by:vulnXuids}});}catch(e){console.warn("affected_by link failed",e);}};
  const enrichCves=async(cves:string[])=>{const up=cves.map(c=>(c||"").toUpperCase()).filter(Boolean);if(!up.length)return;const q=async(ts:string,field:string)=>{try{const r:any=await natsClient.queryData({tablespaceXUID:ts,queryType:"ast_rows",query:{filter:{op:"in",field,value:up},limit:up.length}});return (r?.rows||[]) as any[];}catch{return [];}};try{const[eR,kR,nR]=await Promise.all([q(EPSS_TS,"cve"),q(KEV7_TS,KEV7_CVE_TAG),q(ENISA_TS,"cve_id")]);const e:Record<string,any>={},k:Record<string,any>={},n:Record<string,any>={};for(const r of eR){const c=String(r?.cve??r?.cve_id??"").toUpperCase();if(c)e[c]=r;}for(const r of kR){const c=String(r?.cveID??r?.cve_id??"").toUpperCase();if(c)k[c]=r;}for(const r of nR){const c=String(r?.cve_id??"").toUpperCase();if(c)n[c]=r;}_matchEnrich={epss:{..._matchEnrich.epss,...e},kev:{..._matchEnrich.kev,...k},enisa:{..._matchEnrich.enisa,...n}};setVulnEnrich({..._matchEnrich});}catch(e){console.warn("cve enrich failed",e);}};
  // The platform dropped Grype's match of a given package list (CC-64, answered by CC-122): the added packages are kept, unmatched; matching them as a generated SBOM target is planned (backlog).
    const loadGraphFindings=async()=>{try{const pr:any=await natsClient.queryGraphRecords({tablespaceXUID:GRAPH_TS,query:{mode:"flat",fields:["f_t61474dd45cae4761aac390555dfffce8","f_tce2da8886f2549ada558db9349ddc051 { xuid }"],first:5000}});const prows=(pr?.rows||[]) as any[];const vr:any=await natsClient.queryGraphRecords({tablespaceXUID:VULN_TS,query:{mode:"flat",fields:["f_tc82efa3fac7943c8a6e09596ef3bc6f5","f_t42c617bfad1a40c78fa18965d05a8391","f_td577984ea1d9413e9833a2b3b1759bd7","f_t57d1f1d1f77848acaffdeb1a0fe89a55","f_t27e2f497a1114af9896ca0c9d39ac245","f_tf0545e53e6354add893afb7fd77c3e62"],first:20000}});const vmap:Record<string,any>={};for(const v of ((vr?.rows||[]) as any[])){vmap[v.xuid]={cve_id:v.f_tc82efa3fac7943c8a6e09596ef3bc6f5,severity:v.f_t42c617bfad1a40c78fa18965d05a8391,cvss_score:v.f_td577984ea1d9413e9833a2b3b1759bd7,fixed_version:v.f_t57d1f1d1f77848acaffdeb1a0fe89a55,description:v.f_t27e2f497a1114af9896ca0c9d39ac245,cve_urls:v.f_tf0545e53e6354add893afb7fd77c3e62};}const byPkg:Record<string,any[]>={};const cves=new Set<string>();for(const p of prows){const pid=String(p.f_t61474dd45cae4761aac390555dfffce8||"");if(!pid)continue;const links=(p.f_tce2da8886f2549ada558db9349ddc051||[]) as any[];const fs=links.map((l:any)=>vmap[l?.xuid]).filter(Boolean);byPkg[pid]=fs;for(const f of fs)if(f.cve_id)cves.add(String(f.cve_id).toUpperCase());}if(Object.keys(byPkg).length){_matchFindings={..._matchFindings,...byPkg};setFindingsByPkg({..._matchFindings});await enrichCves([...cves]);}}catch(e){console.warn("loadGraphFindings failed",e);}};
  useEffect(()=>{loadGraphFindings();},[scan,natsClient]);
  useEffect(()=>{let a=true;natsClient.queryRecords({tablespaceXUID:MANUAL_TS,query:{table:MANUAL_TS,filter:{op:"in",field:"source_url",value:[scan]},limit:2000}}).then((r:any)=>{if(a)setManualPkgs(mapManual((r?.rows||[]) as any[]));}).catch(()=>{if(a)setManualPkgs([]);});return()=>{a=false;};},[scan,natsClient]);
  const manualIds=useMemo(()=>new Set(manualPkgs.map(p=>p.pkg_id).filter(Boolean)),[manualPkgs]);
  const myPkgs=useMemo(()=>{const scanned=pkgs.filter(p=>p.source_url===scan);const scannedOnly=scanned.filter(p=>!p.pkg_id||!manualIds.has(p.pkg_id));return[...manualPkgs,...scannedOnly];},[pkgs,scan,manualPkgs,manualIds]);
  const url=meta?.source_url||scan;const urlType=meta?.url_type||"—";
  const pkgById=useMemo(()=>{const m:Record<string,PkgRow>={};for(const p of myPkgs)if(p.pkg_id)m[p.pkg_id]=p;return m;},[myPkgs]);
  const myRels=useMemo(()=>rels.filter(r=>{if(!r.from_pkg_id||!r.to_pkg_id)return false;if(r.source_url&&r.source_url!==scan)return false;return!!pkgById[r.from_pkg_id]&&!!pkgById[r.to_pkg_id];}),[rels,pkgById,scan]);
  const myVulns=useMemo(()=>vulns.filter(v=>{if(!v.pkg_id)return false;if(v.source_url&&v.source_url!==scan)return false;return!!pkgById[v.pkg_id];}),[vulns,pkgById,scan]);
  const kevVulns=useMemo(()=>myVulns.filter(v=>rowListed(v,kev7Lookup,enisaLookup)),[myVulns,kev7Lookup,enisaLookup]); // through every CVE behind a row (cvesFrom, R-107, T2302)
  const kevCveCount=useMemo(()=>exploitedCves(kevVulns,kev7Lookup,enisaLookup).listed.size,[kevVulns,kev7Lookup,enisaLookup]); // unique exploited CVEs (matches repo-list badge), not per-package findings
  const detailWait=!!exWait&&kevVulns.length>0; // R-108, T2212: where a count would show, none while CISA KEV or ENISA EUVD is unavailable or unchecked
  const vulnsByPkg=useMemo(()=>{const m:Record<string,VulnRow[]>={};for(const v of myVulns){if(!v.pkg_id)continue;(m[v.pkg_id]??=[]).push(v);}const sr:Record<SevKey,number>={critical:0,high:1,medium:2,low:3,negligible:4,unknown:5};for(const k of Object.keys(m))m[k].sort((a,b)=>{const r=sr[sevOf(a)]-sr[sevOf(b)];return r!==0?r:Number(b.score||0)-Number(a.score||0);});return m;},[myVulns]);
  const childrenMap=useMemo(()=>{const m:Record<string,Set<string>>={};for(const r of myRels){if(!r.from_pkg_id||!r.to_pkg_id)continue;(m[r.to_pkg_id]??=new Set()).add(r.from_pkg_id);}const o:Record<string,string[]>={};for(const k of Object.keys(m))o[k]=[...m[k]];return o;},[myRels]);
  const childIds=useMemo(()=>{const s=new Set<string>();for(const r of myRels)if(r.from_pkg_id)s.add(r.from_pkg_id);return s;},[myRels]);
  const[tab,setTab]=useState<"tree"|"packages"|"vulns"|"ai"|"usage"|"ansible">("tree");
  const anSt=analysers.status[scan]||{};const forScan=<T extends {scan:string;source_url:string}>(xs:T[])=>xs.filter(x=>x.scan===scan||x.source_url===scan);const[filter,setFilter]=useState("");const[vulnFilter,setVulnFilter]=useState<"all"|"kev"|SevKey>("all");
  const[expanded,setExpanded]=useState<Set<string>>(new Set([`root:${scan}`]));
  const toggle=(id:string)=>setExpanded(prev=>{const n=new Set(prev);n.has(id)?n.delete(id):n.add(id);return n;});
  const tree:TreeNode=useMemo(()=>{
    const root:TreeNode={id:`root:${scan}`,label:scan,kind:"root",count:myPkgs.length,children:[]};
    const byType:Record<string,PkgRow[]>={};for(const p of myPkgs){const t=p.type||"unknown";(byType[t]??=[]).push(p);}
    const sortedTypes=Object.keys(byType).sort();const visited=new Set<string>();let nodeCount=0;const NODE_CAP=8000;
    const buildPkgNode=(pkg:PkgRow,path:string,tf:string):{node:TreeNode;sev:SevCounts}=>{
      const id=`pkg:${scan}:${path}:${pkg.pkg_id}`;const node:TreeNode={id,kind:"package",label:pkg.name||pkg.pkg_id||"?",sublabel:pkg.version?`v${pkg.version}`:undefined,pkg,children:[]};const sev:SevCounts={};if(nodeCount++>NODE_CAP){node.sevCounts=sev;return{node,sev};}
      for(const v of(vulnsByPkg[pkg.pkg_id||""]||[])){const k=sevOf(v);sev[k]=(sev[k]||0)+1;node.children.push({id:`${id}::vuln::${v.vulnerability_id}`,kind:"vuln",label:v.vulnerability_id||"—",vuln:v,children:[]});}
      if(pkg.pkg_id&&!visited.has(pkg.pkg_id)){visited.add(pkg.pkg_id);for(const k of(childrenMap[pkg.pkg_id]||[]).map(cid=>pkgById[cid]).filter(Boolean).sort((a,b)=>(a.name||"").localeCompare(b.name||""))){if(!k.type||k.type===tf){const{node:cn,sev:cs}=buildPkgNode(k,id,tf);node.children.push(cn);for(const sk of Object.keys(cs) as SevKey[])sev[sk]=(sev[sk]||0)+(cs[sk]||0);}}visited.delete(pkg.pkg_id);}
      node.sevCounts=sev;return{node,sev};
    };
    for(const t of sortedTypes){const tn:TreeNode={id:`type:${scan}:${t}`,label:t,kind:"type",color:typeColor(t),count:byType[t].length,children:[]};const rootPkgs=byType[t].filter(p=>p.pkg_id&&!childIds.has(p.pkg_id)).sort((a,b)=>(a.name||"").localeCompare(b.name||""));for(const p of(rootPkgs.length>0?rootPkgs:byType[t])){const{node}=buildPkgNode(p,tn.id,t);tn.children.push(node);}root.children.push(tn);}
    return root;
  },[myPkgs,childrenMap,childIds,pkgById,scan,vulnsByPkg]);
  const filteredPkgs=useMemo(()=>{const q=filter.trim().toLowerCase();if(!q)return myPkgs;return myPkgs.filter(p=>(p.name||"").toLowerCase().includes(q)||(p.version||"").toLowerCase().includes(q)||(p.type||"").toLowerCase().includes(q)||(p.language||"").toLowerCase().includes(q));},[myPkgs,filter]);
  const filteredVulns=useMemo(()=>{let xs=myVulns;if(vulnFilter==="kev")xs=xs.filter(v=>rowListed(v,kev7Lookup,enisaLookup));else if(vulnFilter!=="all")xs=xs.filter(v=>sevOf(v)===vulnFilter);const sr:Record<SevKey,number>={critical:0,high:1,medium:2,low:3,negligible:4,unknown:5};return xs.slice().sort((a,b)=>{const r=sr[sevOf(a)]-sr[sevOf(b)];return r!==0?r:Number(b.score||0)-Number(a.score||0);});},[myVulns,vulnFilter,kev7Lookup,enisaLookup]);
  const expandAll=()=>{const all=new Set<string>();const walk=(n:TreeNode)=>{all.add(n.id);n.children.forEach(walk);};walk(tree);setExpanded(all);};
  const collapseAll=()=>setExpanded(new Set([`root:${scan}`]));
  const expandToVulns=()=>{const target=new Set<string>([`root:${scan}`]);const walk=(n:TreeNode):boolean=>{let has=false;if(n.kind==="vuln"&&(sevOf(n.vuln)==="critical"||sevOf(n.vuln)==="high"))has=true;for(const c of n.children)if(walk(c))has=true;if(has)target.add(n.id);return has;};walk(tree);setExpanded(target);};
  const total=myPkgs.length;const totalRels2=meta?.total_rels?Number(meta.total_rels):myRels.length;const totalVulns3=myVulns.length;
  const scanSev:SevCounts={};for(const v of myVulns){const k=sevOf(v);scanSev[k]=(scanSev[k]||0)+1;}
  return(
    <div>
      <button onClick={onBack} style={{display:"flex",alignItems:"center",gap:6,background:"none",border:"none",cursor:"pointer",color:C.ts,fontSize:14,fontWeight:500,marginBottom:16,padding:0}}><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M19 12H5M12 5l-7 7 7 7"/></svg>Back to repositories</button>
      <div style={{display:"flex",alignItems:"center",gap:8,fontSize:14,color:C.ts,marginBottom:16}}><span onClick={onBack} style={{color:C.acc,cursor:"pointer",fontWeight:500}}>Repositories</span><span style={{color:C.tt}}>›</span><span style={{fontWeight:500,color:C.tp}}>{repoName(url)||scan}</span></div>
      <div style={{background:C.surface,border:`1px solid ${C.bd}`,borderRadius:14,padding:"20px 22px",marginBottom:14}}>
        <div style={{display:"flex",alignItems:"flex-start",justifyContent:"space-between",marginBottom:18,gap:16}}>
          <div style={{minWidth:0,flex:1}}>
            <div style={{fontSize:20,fontWeight:600,color:C.tp,fontFamily:"ui-monospace,SFMono-Regular,Menlo,monospace",overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap",marginBottom:10}}>{url||"—"}</div>
            <div style={{display:"flex",flexWrap:"wrap",alignItems:"center",gap:6}}>{urlType&&urlType!=="—"&&<span style={{background:"rgba(91,157,255,0.15)",color:"#93c5fd",fontSize:11,fontWeight:600,padding:"4px 10px",borderRadius:6,textTransform:"uppercase",letterSpacing:"0.06em",border:"1px solid rgba(91,157,255,0.3)"}}>{urlType}</span>}{cardNoClean(!!meta?.partial,myVulns.length)?null:<SevBadges counts={scanSev} unmatched={notMatchedWords(meta?.vuln_status)}/>}<CiCountTag vulns={myVulns} pkgById={pkgById}/></div>
          </div>
          <div style={{textAlign:"right",flexShrink:0}}>
            <div style={{display:"inline-flex",alignItems:"center",gap:7,fontSize:12,color:C.ok,fontWeight:500,background:"rgba(52,211,153,0.12)",border:"1px solid rgba(52,211,153,0.25)",padding:"5px 11px",borderRadius:999}}><span style={{width:7,height:7,borderRadius:"50%",background:C.ok,animation:"dkpulse 1.8s ease infinite"}}/>Live</div>
            {updatedAt>0&&<div style={{fontSize:12,color:C.tt,marginTop:6}}>Updated {fmtTime(updatedAt)}</div>}
          </div>
        </div>
        {detailWait&&<div data-testid="detail-exploited-wait" title={exWait} style={{display:"flex",alignItems:"center",gap:8,background:"rgba(251,146,60,0.06)",border:`1px solid ${C.bd}`,borderRadius:8,padding:"9px 12px",marginBottom:16}}><FlameIcon size={16} color={C.tt}/><span style={{fontSize:13,color:C.tt}}>… actively exploited</span></div>}
        {!detailWait&&kevVulns.length>0&&<div style={{display:"flex",alignItems:"center",gap:8,background:"rgba(251,146,60,0.12)",border:"1px solid rgba(251,146,60,0.3)",borderRadius:8,padding:"9px 12px",marginBottom:16}}><FlameIcon size={16} color={C.kev}/><span style={{fontSize:13,color:"#fdba74",fontWeight:500}}>{kevCveCount} actively exploited</span><span style={{fontSize:12,color:C.tt}}>· CISA KEV / ENISA KEV</span></div>}
        <div style={{display:"grid",gridTemplateColumns:"repeat(4,1fr)",borderTop:`1px solid ${C.bd}`,paddingTop:18}}>
          {[["Packages",sourceTotal(!!meta?.partial,total,meta?.total_packages),undefined],["Relationships",sourceTotal(!!meta?.partial,totalRels2),undefined],["Vulns",sourceTotal(!!meta?.partial,totalVulns3,meta?.total_vulns),totalVulns3>0||(meta?.partial&&Number(meta.total_vulns)>0)?C.dng:undefined],["KEV/ENISA",exploitedTile({wait:!!exWait,partial:!!meta?.partial,count:kevCveCount}),!exWait&&kevCveCount>0?C.kev:undefined]].map(([label,value,accent],i)=>(
            <div key={i} style={{padding:"0 16px",borderLeft:i>0?`1px solid ${C.bd}`:"none",minWidth:0}}>
              <div style={{fontSize:11,color:C.tt,fontWeight:500,textTransform:"uppercase",letterSpacing:"0.07em",marginBottom:6}}>{label}</div>
              <div style={{fontSize:18,fontWeight:600,color:accent||C.tp,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap",fontVariantNumeric:"tabular-nums"}}>{value}</div>
            </div>
          ))}
        </div>
      </div>
      {meta?.partial&&<div role="status" data-testid="detail-rows-missing" style={{fontSize:13,color:C.ts,margin:"0 0 12px"}}>{ROWS_MISSING}</div>}
      <div style={{background:C.surface,border:`1px solid ${C.bd}`,borderRadius:14,overflow:"hidden"}}>
        <div style={{display:"flex",borderBottom:`1px solid ${C.bd}`,alignItems:"center",justifyContent:"space-between",background:C.surface2}}>
          <div style={{display:"flex",padding:"4px 4px 0 4px"}}>{(["tree","packages","vulns","ai","usage","ansible"] as const).map(t=>{const active=tab===t;const lbl=t==="vulns"?"vulnerabilities":t==="ai"?anLabel("ai-models"):t==="usage"?anLabel("python-usage"):t==="ansible"?anLabel("ansible"):t;return<button key={t} onClick={()=>setTab(t)} style={{padding:"12px 22px",border:"none",background:active?C.surface:"transparent",fontSize:13.5,fontWeight:500,cursor:"pointer",color:active?C.acc:C.ts,borderRadius:"8px 8px 0 0",borderBottom:active?`2px solid ${C.acc}`:"2px solid transparent",marginBottom:-1,textTransform:(t==="ai"||t==="usage"||t==="ansible")?"none":"capitalize"}}>{lbl}</button>;})}</div>
          {tab==="tree"&&<div style={{display:"flex",gap:8,paddingRight:16}}><button onClick={expandToVulns} style={{...btnSmall,color:"#fca5a5",borderColor:"rgba(248,113,113,0.4)",background:"rgba(248,113,113,0.1)"}}>Show vulnerabilities</button><button onClick={expandAll} style={btnSmall}>Expand all</button><button onClick={collapseAll} style={btnSmall}>Collapse all</button></div>}
          {tab==="packages"&&<div style={{paddingRight:16,display:"flex",gap:8,alignItems:"center"}}><input value={filter} onChange={e=>setFilter(e.target.value)} placeholder="Filter packages…" style={{fontSize:13,padding:"7px 12px",border:`1px solid ${C.bd}`,borderRadius:8,outline:"none",width:220,background:C.surface,color:C.tp}}/><span style={{fontSize:12,color:C.ts}}>Packages you add here are not checked for vulnerabilities until package matching returns.</span><button onClick={()=>{setManualMsg("");setModal({mode:"add",pkg_id:"",name:"",version:"",type:"",language:"",location:""});}} style={{...btnSmall,background:"rgba(91,157,255,0.12)",color:C.acc,borderColor:"rgba(91,157,255,0.35)",fontWeight:600,whiteSpace:"nowrap"}}>+ Add package</button></div>}
          {tab==="vulns"&&(
            <div style={{paddingRight:16,display:"flex",gap:6,alignItems:"center"}}>
              <button onClick={()=>{const pkgLabel=(v:VulnRow)=>{const p=pkgById[v.pkg_id||""];return p?`${p.name}@${p.version||""}`:v.pkg_id||"";};const hdr=SOURCE_CSV_HEADER;const lines=filteredVulns.map(v=>sourceCsvLine(v,{kev:kev7Lookup,enisa:enisaLookup,epss:epssLookup},pkgLabel(v),CI_CSV[ciContext(pkgById[v.pkg_id||""])]));const csv=[hdr.join(","),...lines].join("\n");const a=document.createElement("a");a.href="data:text/csv;charset=utf-8,"+encodeURIComponent(csv);a.download=`vulns-${repoName(scan)}-${new Date().toISOString().slice(0,10)}.csv`;a.click();}} style={{...btnSmall,background:"rgba(91,157,255,0.12)",color:C.acc,borderColor:"rgba(91,157,255,0.35)",display:"inline-flex",alignItems:"center",gap:5}}>
                <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>Export CSV
              </button>
              {(["all","kev","critical","high","medium","low"] as const).map(k=>{const active=vulnFilter===k;const isKev=k==="kev";const sty=(k==="all"||isKev)?null:SEV_STYLE[k as SevKey];return<button key={k} onClick={()=>setVulnFilter(k)} style={{...btnSmall,background:active?(isKev?C.kev:sty?.solid||C.acc):C.surface,color:active?(isKev?"#1a0a00":sty?.solidText||"#07203f"):C.ts,borderColor:active?(isKev?C.kev:sty?.solid||C.acc):C.bd,display:"inline-flex",alignItems:"center",gap:4,textTransform:"capitalize"}}>{isKev&&<FlameIcon size={11} color={active?"#1a0a00":C.kev}/>}{k}</button>;})}
            </div>
          )}
        </div>
{modal&&modal.mode==="edit"&&(<div onClick={()=>{if(!saving)setModal(null);}} style={{position:"fixed",inset:0,background:"rgba(0,0,0,0.55)",display:"flex",alignItems:"center",justifyContent:"center",zIndex:1000}}><div onClick={e=>e.stopPropagation()} style={{background:C.surface,border:"1px solid "+C.bd,borderRadius:12,padding:22,width:420,maxWidth:"92vw"}}><div style={{fontSize:15,fontWeight:600,color:C.tp,marginBottom:4}}>Edit package</div><div style={{fontSize:12,color:C.tt,marginBottom:16}}>{repoName(scan)}</div>{([["name","Name *"],["version","Version"],["type","Type"],["language","Language"],["location","Location"]] as const).map(([k,lbl])=>(<div key={k} style={{marginBottom:11}}><div style={{fontSize:12,color:C.ts,marginBottom:5}}>{lbl}</div><input value={(modal as any)[k]} onChange={e=>{const val=e.target.value;setModal(m=>m?{...m,[k]:val}:m);}} style={{width:"100%",boxSizing:"border-box",fontSize:13,padding:"8px 11px",border:"1px solid "+C.bd,borderRadius:8,outline:"none",background:C.surface2,color:C.tp}}/></div>))}{manualMsg&&<div style={{fontSize:12,color:C.dng,margin:"4px 0 8px"}}>{manualMsg}</div>}<div style={{display:"flex",justifyContent:"flex-end",gap:8,marginTop:10}}><button disabled={saving} onClick={()=>setModal(null)} style={btnSmall}>Cancel</button><button disabled={saving} onClick={async()=>{const m=modal;if(!m)return;if(!m.name.trim()){setManualMsg("Name is required");return;}setSaving(true);setManualMsg("");const row={pkg_id:m.pkg_id,name:m.name.trim(),version:m.version.trim(),type:m.type.trim()||"manual",language:m.language.trim(),location:m.location.trim(),source_url:scan};let res:any;try{res=await natsClient.editRecord({tablespaceXUID:MANUAL_TS,row});}catch(err:any){res={status:"error",message:String(err&&err.message||err)};}setSaving(false);if(res&&res.status==="success"){await graphProject("edit",row);setModal(null);loadManual();_manualRefresh?.();}else{setManualMsg((res&&res.message)||"Write failed");}}} style={{...btnSmall,background:C.acc,color:"#fff",borderColor:C.acc,fontWeight:600}}>{saving?"Saving…":"Save"}</button></div></div></div>)}
{false&&tab==="packages"&&Object.keys(findingsByPkg).length>0&&(<div style={{margin:"12px 0",padding:"12px 14px",background:"rgba(248,113,113,0.05)",border:"1px solid rgba(248,113,113,0.25)",borderRadius:8}}><div style={{fontSize:11,color:C.tt,letterSpacing:"0.08em",marginBottom:10}}>MATCHED VULNERABILITIES</div>{Object.entries(findingsByPkg).map(([pid,fs])=>(<div key={pid} style={{marginBottom:12}}><div style={{fontSize:13,fontWeight:600,color:C.tp,marginBottom:6}}>{pkgById[pid]?.name||pid}{pkgById[pid]?.version?<span style={{color:C.ts,fontFamily:"monospace",fontSize:12,fontWeight:400,marginLeft:8}}>{pkgById[pid].version}</span>:null}</div>{(fs as any[]).length===0?<div style={{fontSize:12,color:C.ok}}>No known vulnerabilities</div>:<div style={{display:"flex",flexDirection:"column",gap:5}}>{(fs as any[]).map((f,i)=>{const cve=String(f.cve_id||"").toUpperCase();const ep=vulnEnrich.epss[cve]||epssLookup[cve];const kev=vulnEnrich.kev[cve]||kev7Lookup[cve];const sc=ep?.epss_score??ep?.epss;return(<div key={i} style={{display:"flex",alignItems:"center",gap:12,fontSize:12}}><span style={{fontFamily:"monospace",color:C.acc,minWidth:130}}>{f.cve_id||"—"}</span><span style={{color:C.ts,minWidth:64}}>{f.severity||"—"}</span><span style={{color:C.tt}}>CVSS {f.cvss_score||"—"}</span><span style={{color:C.tt}}>EPSS {sc!=null&&sc!==""?(typeof sc==="number"?sc.toFixed(3):sc):"—"}</span>{kev?<span style={{color:C.kev,fontWeight:600}}>KEV</span>:null}</div>);})}</div>}</div>))}</div>)}{false&&tab==="packages"&&manualPkgs.length>0&&(<div style={{margin:"4px 0 12px",padding:"10px 14px",background:"rgba(91,157,255,0.06)",border:"1px solid rgba(91,157,255,0.25)",borderRadius:8}}><div style={{fontSize:10,color:C.tt,letterSpacing:"0.08em",marginBottom:8}}>MANUAL PACKAGES · {manualPkgs.length}</div><div style={{display:"flex",flexDirection:"column",gap:7}}>{manualPkgs.map(p=>(<div key={p.pkg_id} style={{display:"flex",alignItems:"center",gap:10,fontSize:13}}><span style={{fontWeight:500,color:C.tp}}>{p.name||"—"}</span><span style={{color:C.ts,fontFamily:"monospace",fontSize:12}}>{p.version||"—"}</span>{p.type&&<span style={{color:C.tt,fontSize:11}}>{p.type}</span>}<span style={{marginLeft:"auto",display:"flex",gap:6}}><button onClick={()=>{setManualMsg("");setModal({mode:"edit",pkg_id:p.pkg_id||"",name:p.name||"",version:p.version||"",type:p.type||"",language:p.language||"",location:p.location||""});}} style={btnSmall}>Edit</button><button onClick={async()=>{if(typeof window!=="undefined"&&!window.confirm("Delete "+(p.name||p.pkg_id)+"?"))return;let res:any;try{res=await natsClient.deleteRecord({tablespaceXUID:MANUAL_TS,row:{pkg_id:p.pkg_id}});}catch(err:any){res={status:"error",message:String(err&&err.message||err)};}if(res&&res.status==="success"){await graphDelete(p.pkg_id||"");loadManual();_manualRefresh?.();}else setManualMsg((res&&res.message)||"Delete failed");}} style={{...btnSmall,color:"#fca5a5",borderColor:"rgba(248,113,113,0.4)"}}>Delete</button></span></div>))}</div></div>)}
        {tab==="tree"&&(myPkgs.length===0?<div style={{padding:"40px 0",textAlign:"center",color:C.ts,fontSize:14}}>Waiting for live data…</div>:<div><TreeRow node={tree} depth={0} expanded={expanded} toggle={toggle}/></div>)}
        {tab==="packages"&&(<div style={{padding:"4px 0"}}>{(filteredPkgs.length===0&&!(modal&&modal.mode==="add"))?<div style={{padding:"40px 0",textAlign:"center",color:C.ts,fontSize:14}}>{myPkgs.length===0?"Waiting for live data…":"No packages match the filter."}</div>:<table style={{width:"100%",borderCollapse:"collapse",fontSize:13}}><thead><tr style={{borderBottom:`1px solid ${C.bd}`}}>{["Name","Version","Type","Language","Vulns","Location","Source"].map(h=><th key={h} style={{textAlign:"left",padding:"10px 14px",color:C.ts,fontWeight:500,fontSize:12}}>{h}</th>)}</tr></thead><tbody>{modal&&modal.mode==="add"&&(<tr style={{borderBottom:`1px solid ${C.bd}`,background:"rgba(91,157,255,0.08)"}}><td style={{padding:"6px 10px"}}><input autoFocus value={modal.name} onChange={e=>{const v=e.target.value;setModal(m=>m?{...m,name:v}:m);}} placeholder="name *" style={{width:"100%",boxSizing:"border-box",fontSize:12,padding:"6px 8px",border:"1px solid "+C.bd,borderRadius:6,background:C.surface2,color:C.tp,outline:"none"}}/></td><td style={{padding:"6px 10px"}}><input value={modal.version} onChange={e=>{const v=e.target.value;setModal(m=>m?{...m,version:v}:m);}} placeholder="version" style={{width:"100%",boxSizing:"border-box",fontSize:12,padding:"6px 8px",border:"1px solid "+C.bd,borderRadius:6,background:C.surface2,color:C.tp,outline:"none"}}/></td><td style={{padding:"6px 10px"}}><input value={modal.type} onChange={e=>{const v=e.target.value;setModal(m=>m?{...m,type:v}:m);}} placeholder="type" style={{width:"100%",boxSizing:"border-box",fontSize:12,padding:"6px 8px",border:"1px solid "+C.bd,borderRadius:6,background:C.surface2,color:C.tp,outline:"none"}}/></td><td style={{padding:"6px 10px"}}><input value={modal.language} onChange={e=>{const v=e.target.value;setModal(m=>m?{...m,language:v}:m);}} placeholder="language" style={{width:"100%",boxSizing:"border-box",fontSize:12,padding:"6px 8px",border:"1px solid "+C.bd,borderRadius:6,background:C.surface2,color:C.tp,outline:"none"}}/></td><td style={{padding:"6px 10px",color:C.tt,fontSize:11}}>—</td><td style={{padding:"6px 10px"}}><input value={modal.location} onChange={e=>{const v=e.target.value;setModal(m=>m?{...m,location:v}:m);}} placeholder="location" style={{width:"100%",boxSizing:"border-box",fontSize:12,padding:"6px 8px",border:"1px solid "+C.bd,borderRadius:6,background:C.surface2,color:C.tp,outline:"none"}}/></td><td style={{padding:"6px 10px",whiteSpace:"nowrap"}}><span style={{display:"inline-flex",gap:6,alignItems:"center"}}><button disabled={saving} onClick={async()=>{const m=modal;if(!m)return;if(!m.name.trim()){setManualMsg("Name is required");return;}setSaving(true);setManualMsg("");const pid="manual:"+Date.now().toString(36)+Math.random().toString(36).slice(2,7);const row={pkg_id:pid,name:m.name.trim(),version:m.version.trim(),type:m.type.trim()||"manual",language:m.language.trim(),location:m.location.trim(),source_url:scan};let res:any;try{res=await natsClient.createRecord({tablespaceXUID:MANUAL_TS,row});}catch(err:any){res={status:"error",message:String(err&&err.message||err)};}setSaving(false);if(res&&res.status==="success"){await graphProject("add",row);setModal(null);loadManual();_manualRefresh?.();}else{setManualMsg((res&&res.message)||"Write failed");}}} style={{...btnSmall,background:C.acc,color:"#fff",borderColor:C.acc,fontWeight:600}}>{saving?"…":"Add"}</button><button disabled={saving} onClick={()=>{setModal(null);setManualMsg("");}} style={btnSmall}>Cancel</button>{manualMsg&&<span style={{color:C.dng,fontSize:11}}>{manualMsg}</span>}</span></td></tr>)}{filteredPkgs.slice(0,5000).map((p,i)=>{const col=typeColor(p.type||"unknown");const pvs=vulnsByPkg[p.pkg_id||""]||[];const mfnd=findingsByPkg[p.pkg_id||""]||[];const pvc:SevCounts={};for(const v of pvs){const k=sevOf(v);pvc[k]=(pvc[k]||0)+1;}for(const f of mfnd){const sk=String(f.severity||"").toLowerCase();if(sk)pvc[sk as SevKey]=(pvc[sk as SevKey]||0)+1;}return<tr key={i} style={{borderBottom:`1px solid ${C.bd}`}}><td style={{padding:"10px 14px",color:C.tp,fontWeight:500}}>{p.name||"—"}</td><td style={{padding:"10px 14px",color:C.ts,fontFamily:"monospace",fontSize:12}}>{p.version||"—"}</td><td style={{padding:"10px 14px"}}>{p.type?<span style={{background:col+"22",color:col,border:"1px solid "+col+"44",borderRadius:4,padding:"2px 8px",fontSize:11,fontWeight:500,display:"inline-flex",alignItems:"center",gap:5}}><EcoIcon type={p.type} size={11} color={col}/>{p.type}</span>:"—"}<CiTag ctx={ciContext(p)}/></td><td style={{padding:"10px 14px",color:C.ts,fontSize:12}}>{p.language||"—"}</td><td style={{padding:"10px 14px"}}><div style={{display:"flex",gap:4,flexWrap:"wrap"}}>{(pvs.length>0||mfnd.length>0)?<SevBadges counts={pvc} compact/>:<span style={{color:C.tt,fontSize:12}}>—</span>}</div></td><td style={{padding:"10px 14px",color:C.tt,fontSize:11,fontFamily:"monospace",maxWidth:240,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}}>{p.location||"—"}</td><td style={{padding:"10px 14px"}}>{manualIds.has(p.pkg_id||"")?<span style={{display:"flex",gap:6}}><button onClick={()=>{setManualMsg("");setModal({mode:"edit",pkg_id:p.pkg_id||"",name:p.name||"",version:p.version||"",type:p.type||"",language:p.language||"",location:p.location||""});}} style={btnSmall}>Edit</button><button onClick={async()=>{if(typeof window!=="undefined"&&!window.confirm("Delete "+(p.name||p.pkg_id)+"?"))return;let res:any;try{res=await natsClient.deleteRecord({tablespaceXUID:MANUAL_TS,row:{pkg_id:p.pkg_id}});}catch(err:any){res={status:"error",message:String(err&&err.message||err)};}if(res&&res.status==="success"){await graphDelete(p.pkg_id||"");loadManual();_manualRefresh?.();}else setManualMsg((res&&res.message)||"Delete failed");}} style={{...btnSmall,color:"#fca5a5",borderColor:"rgba(248,113,113,0.4)"}}>Delete</button></span>:<span style={{color:C.tt,fontSize:11,letterSpacing:"0.05em"}}>scanned</span>}</td></tr>;})}</tbody></table>}</div>)}
        {tab==="vulns"&&(<div style={{padding:"4px 0"}}>{filteredVulns.length===0?<div style={{padding:"40px 0",textAlign:"center",color:C.ts,fontSize:14}}>{myVulns.length===0?noVulnsWords(notMatchedWords(meta?.vuln_status),!!meta?.partial):"No vulnerabilities match the filter."}</div>:<table style={{width:"100%",borderCollapse:"collapse",fontSize:13}}><thead><tr style={{borderBottom:`1px solid ${C.bd}`}}>{["CVE","Severity","EPSS","CISA KEV","ENISA","Package","Fix","Description"].map(h=><th key={h} style={{textAlign:"left",padding:"10px 14px",color:C.ts,fontWeight:500,fontSize:12}}>{h}</th>)}</tr></thead><tbody>{filteredVulns.slice(0,5000).map((v,i)=>{const p=pkgById[v.pkg_id||""];const sty=SEV_STYLE[sevOf(v)];const cid=(v.cve||v.vulnerability_id||"").toUpperCase();const cs=cvesFrom(v);const k7=listedRow(cs,kev7Lookup),en=listedRow(cs,enisaLookup),ep=topEpssRow(cs,epssLookup);const epssVal=ep?.epss_score||en?.epss;const vid=v.cve||v.vulnerability_id||"";const rk=String(v.pkg_id||"")+"|"+cid+"|"+i;const open=openV===rk;return<Fragment key={rk}><tr onClick={()=>setOpenV(open?null:rk)} style={{borderBottom:`1px solid ${C.bd}`,background:(k7||en)?"rgba(251,146,60,0.04)":"transparent",cursor:"pointer"}}><td style={{padding:"10px 14px",color:C.tp,fontFamily:"monospace",fontSize:12,fontWeight:500,whiteSpace:"nowrap"}}><RowChevron open={open}/><VulnIdLink id={vid} refs={refUrls(v)}/></td><td style={{padding:"10px 14px"}}><span style={{background:sty.solid,color:sty.solidText,fontSize:10,fontWeight:600,padding:"2px 7px",borderRadius:4,letterSpacing:"0.03em"}}>{sty.label}{v.score?" · "+v.score:""}</span></td><td style={{padding:"10px 14px"}}>{epssVal?(()=>{const sc=parseFloat(epssVal);const col=sc>=0.5?"#ff4d6d":sc>=0.1?"#ff8c42":"#4cc9f0";const pl=ep?.percentile?parseFloat(ep.percentile):NaN;return<span style={{fontFamily:"monospace",fontSize:12,color:col,fontWeight:600,display:"inline-flex",alignItems:"baseline",gap:5}} title="EPSS score (0-1) · percentile">{sc.toFixed(5)}{!isNaN(pl)&&<span style={{color:C.tt,fontWeight:500,fontSize:11}}>({(pl*100).toFixed(1)}%)</span>}</span>;})():<span style={{color:C.tt,fontSize:12}}>—</span>}</td><td style={{padding:"10px 14px"}}>{k7?<span style={{display:"inline-flex",alignItems:"center",gap:4,background:"rgba(251,146,60,0.15)",color:"#fdba74",fontSize:11,fontWeight:600,padding:"2px 7px",borderRadius:4,border:"1px solid rgba(251,146,60,0.4)"}}><FlameIcon size={10} color="#fb923c"/>Yes</span>:<span style={{color:C.tt,fontSize:12}}>—</span>}</td><td style={{padding:"10px 14px"}}>{en?<span style={{display:"inline-flex",alignItems:"center",gap:4,background:"rgba(167,139,250,0.15)",color:"#c4b5fd",fontSize:11,fontWeight:600,padding:"2px 7px",borderRadius:4,border:"1px solid rgba(167,139,250,0.4)"}} title={en.euvd_id?`ENISA · ${en.euvd_id}`:"ENISA KEV"}>Yes{en.exploited_since?" ⚡":""}</span>:<span style={{color:C.tt,fontSize:12}}>—</span>}</td><td style={{padding:"10px 14px",color:C.tp}}>{p?`${p.name} ${p.version?"@"+p.version:""}`:v.pkg_id}<CiTag ctx={ciContext(p)}/></td><td style={{padding:"10px 14px",color:v.fixed_version?"#6ee7b7":C.tt,fontSize:12,fontFamily:"monospace"}}>{v.fixed_version||"—"}</td><td style={{padding:"10px 14px",color:C.ts,fontSize:12,maxWidth:280,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}} title={v.description}>{v.description||"—"}</td></tr>{open&&<tr style={{borderBottom:`1px solid ${C.bd}`}}><td colSpan={8} style={{padding:0}}><VulnDetail id={vid} refs={refUrls(v)} location={p?.location} ci={ciContext(p)}/></td></tr>}</Fragment>;})}</tbody></table>}</div>)}
        {tab==="ai"&&<AnTabBody st={anSt["ai-models"]}>{anHead("MODELS")}<ModelsTable models={forScan(analysers.models)}/>{anHead("AI MODEL FINDINGS")}<FindingsTable findings={forScan(analysers.aiFindings)} empty="No AI model findings."/></AnTabBody>}
        {tab==="usage"&&<AnTabBody st={anSt["python-usage"]}><UsageTable rows={forScan(analysers.usage)}/></AnTabBody>}
        {tab==="ansible"&&<AnTabBody st={anSt["ansible"]}>{anHead("MODULES")}<AnsibleTable deps={forScan(analysers.ansibleDeps)}/>{anHead("ANSIBLE FINDINGS")}<FindingsTable findings={forScan(analysers.ansibleFindings)} empty="No Ansible findings."/></AnTabBody>}
      </div>
    </div>
  );
}

// ── Nav ───────────────────────────────────────────────────────────
// ── Products (products → components → sources hierarchy) ──────────
const PRODUCTS_TS="te6488fec47834a3182a2d3510abf8ebb";
const COMPONENTS_TS="te7421225324f404db0ef276f302772e6";
const SRCASSIGN_TS="tf38ef22539a64d7eadff1483100b9c21";
function ProductsPage({natsClient,scanNames,vulns,pkgs,metaByScan,kev7Lookup,enisaLookup,exWait,onPickSource}:{natsClient:any;scanNames:string[];vulns:VulnRow[];pkgs:PkgRow[];metaByScan:Record<string,MetaRow>;kev7Lookup:Record<string,Kev7Row>;enisaLookup:Record<string,EnisaRow>;exWait:string;onPickSource:(s:string)=>void;}){
  const[products,setProducts]=useState<any[]>([]);const[comps,setComps]=useState<any[]>([]);const[assigns,setAssigns]=useState<any[]>([]);
  const[selProd,setSelProd]=useState<string|null>(null);const[expComp,setExpComp]=useState<string|null>(null);
  const[busy,setBusy]=useState(false);const[msg,setMsg]=useState("");
  const[npForm,setNpForm]=useState<{name:string;version:string;description:string}|null>(null);
  const[ncForm,setNcForm]=useState<{name:string;type:string}|null>(null);const[assignFor,setAssignFor]=useState<string|null>(null);
  const load=async()=>{const nc:any=natsClient;if(!nc)return;try{const[pr,cr,ar]=await Promise.all([nc.queryRecords({tablespaceXUID:PRODUCTS_TS,query:{table:PRODUCTS_TS,limit:1000}}),nc.queryRecords({tablespaceXUID:COMPONENTS_TS,query:{table:COMPONENTS_TS,limit:2000}}),nc.queryRecords({tablespaceXUID:SRCASSIGN_TS,query:{table:SRCASSIGN_TS,limit:5000}})]);setProducts(((pr?.rows||[]) as any[]).slice().sort((a,b)=>String(a.name||"").localeCompare(String(b.name||""))));setComps((cr?.rows||[]) as any[]);setAssigns((ar?.rows||[]) as any[]);}catch(e){console.warn("[products] load failed",e);}};
  useEffect(()=>{load();},[natsClient]);
  const sources=useMemo(()=>{const list:{id:string;kind:string;label:string}[]=[];for(const s of scanNames){const u=metaByScan[s]?.source_url||s;const ut=metaByScan[s]?.url_type;const img=ut==="image"||ut==="docker";list.push({id:s,kind:img?"image":"repo",label:img?shortUrl(u):repoName(u)});}return list;},[scanNames,metaByScan]);
  const srcMap=useMemo(()=>{const m:Record<string,{id:string;kind:string;label:string}>={};for(const s of sources)m[s.id]=s;return m;},[sources]);
  const pkgIdToScan=useMemo(()=>{const m:Record<string,string>={};for(const p of pkgs)if(p.pkg_id&&p.source_url)m[p.pkg_id]=p.source_url;return m;},[pkgs]);
  const vulnsBySrc=useMemo(()=>{const m:Record<string,VulnRow[]>={};for(const v of vulns){const s=v.source_url||pkgIdToScan[v.pkg_id||""];if(!s)continue;(m[s]=m[s]||[]).push(v);}return m;},[vulns,pkgIdToScan]);
  const sevBySrc=useMemo(()=>{const m:Record<string,SevCounts>={};for(const s of Object.keys(vulnsBySrc)){const c:SevCounts={};for(const v of vulnsBySrc[s]){const k=sevOf(v);c[k]=(c[k]||0)+1;}m[s]=c;}return m;},[vulnsBySrc]);
  // The distinct CVEs behind a source's rows and those on CISA KEV or ENISA EUVD (cvesFrom, R-107, T2215, T2302).
  const exploitedBySrc=useMemo(()=>{const m:Record<string,{cves:Set<string>;listed:Set<string>}>={};for(const s of sources)m[s.id]=exploitedCves(vulnsBySrc[s.id]||[],kev7Lookup,enisaLookup);return m;},[sources,vulnsBySrc,kev7Lookup,enisaLookup]);
  // exploited counts a CVE in two of the sources once (R-107, T2302), and is null while CISA KEV or ENISA EUVD is unavailable or unchecked and the rollup has a CVE (R-108, T2214).
  const rollup=(ids:string[])=>{const c:SevCounts={};const ex=new Set<string>(),cves=new Set<string>();let um="";for(const id of ids){um=um||notMatchedWords(metaByScan[id]?.vuln_status);const sc=sevBySrc[id]||{};for(const k of Object.keys(sc))c[k as SevKey]=(c[k as SevKey]||0)+(sc[k as SevKey]||0);const e=exploitedBySrc[id];if(e){for(const x of e.listed)ex.add(x);for(const x of e.cves)cves.add(x);}}return{counts:c,exploited:exWait&&cves.size>0?null:ex.size,unmatched:um};};
  const compsOf=(pid:string)=>comps.filter(c=>c.product_id===pid);
  const srcOfComp=(cid:string)=>assigns.filter(a=>a.component_id===cid).map(a=>String(a.source_url));
  const srcOfProd=(pid:string)=>assigns.filter(a=>a.product_id===pid).map(a=>String(a.source_url));
  const unassigned=useMemo(()=>{const used=new Set(assigns.map(a=>String(a.source_url)));return sources.filter(s=>!used.has(s.id));},[sources,assigns]);
  const createProduct=async()=>{if(!npForm||!npForm.name.trim())return;setBusy(true);setMsg("");const row={product_id:"prod:"+Date.now().toString(36)+Math.random().toString(36).slice(2,6),name:npForm.name.trim(),version:npForm.version.trim(),description:npForm.description.trim(),created_at:new Date().toISOString()};let res:any;try{res=await natsClient.createRecord({tablespaceXUID:PRODUCTS_TS,row});}catch(e:any){res={status:"error",message:String(e?.message||e)};}setBusy(false);if(res?.status==="success"){setNpForm(null);load();}else setMsg(res?.message||"Create failed");};
  const createComponent=async(pid:string)=>{if(!ncForm||!ncForm.name.trim())return;setBusy(true);setMsg("");const row={component_id:"comp:"+Date.now().toString(36)+Math.random().toString(36).slice(2,6),name:ncForm.name.trim(),product_id:pid,type:ncForm.type.trim(),created_at:new Date().toISOString()};let res:any;try{res=await natsClient.createRecord({tablespaceXUID:COMPONENTS_TS,row});}catch(e:any){res={status:"error",message:String(e?.message||e)};}setBusy(false);if(res?.status==="success"){setNcForm(null);load();}else setMsg(res?.message||"Create failed");};
  const assignSource=async(cid:string,pid:string,sid:string)=>{setBusy(true);setMsg("");let res:any;try{res=await natsClient.createRecord({tablespaceXUID:SRCASSIGN_TS,row:{source_url:sid,component_id:cid,product_id:pid}});}catch(e:any){res={status:"error",message:String(e?.message||e)};}setBusy(false);if(res?.status==="success"){setAssignFor(null);load();}else setMsg(res?.message||"Assign failed");};
  const unassign=async(sid:string)=>{setBusy(true);let res:any;try{res=await natsClient.deleteRecord({tablespaceXUID:SRCASSIGN_TS,row:{source_url:sid}});}catch(e:any){res={status:"error",message:String(e?.message||e)};}setBusy(false);if(res?.status==="success")load();else setMsg(res?.message||"Remove failed");};
  const delProduct=async(pid:string)=>{if(typeof window!=="undefined"&&!window.confirm("Delete this product and its components?"))return;setBusy(true);try{for(const a of assigns.filter(x=>x.product_id===pid))await natsClient.deleteRecord({tablespaceXUID:SRCASSIGN_TS,row:{source_url:a.source_url}});for(const c of compsOf(pid))await natsClient.deleteRecord({tablespaceXUID:COMPONENTS_TS,row:{component_id:c.component_id}});await natsClient.deleteRecord({tablespaceXUID:PRODUCTS_TS,row:{product_id:pid}});}catch(e){}setBusy(false);setSelProd(null);load();};
  const delComponent=async(cid:string)=>{if(typeof window!=="undefined"&&!window.confirm("Delete this component?"))return;setBusy(true);try{for(const a of assigns.filter(x=>x.component_id===cid))await natsClient.deleteRecord({tablespaceXUID:SRCASSIGN_TS,row:{source_url:a.source_url}});await natsClient.deleteRecord({tablespaceXUID:COMPONENTS_TS,row:{component_id:cid}});}catch(e){}setBusy(false);load();};
  const bd=`1px solid ${C.bd}`;
  const btn:any={fontSize:12,padding:"6px 11px",border:bd,borderRadius:8,background:C.surface,color:C.ts,cursor:"pointer",whiteSpace:"nowrap"};
  const btnP:any={...btn,background:C.acc,color:"#fff",borderColor:C.acc,fontWeight:600};
  const inp:any={width:"100%",boxSizing:"border-box",fontSize:13,padding:"8px 11px",border:bd,borderRadius:8,outline:"none",background:C.surface2,color:C.tp};
  const ExpBadge=({n}:{n:number|null})=>n===null?<span data-testid="products-exploited-wait" title={exWait} style={{color:C.tt,fontSize:11,display:"inline-flex",alignItems:"center",gap:3}}><FlameIcon size={11} color={C.tt}/>…</span>:n>0?<span style={{color:"#fca5a5",fontSize:11,display:"inline-flex",alignItems:"center",gap:3}}><FlameIcon size={11} color="#f87171"/>{n}</span>:null;
  const SEVK:SevKey[]=["critical","high","medium","low"];
  const sevTotal=(c:SevCounts)=>Object.keys(c).reduce((s,k)=>s+(c[k as SevKey]||0),0);
  const SevBar=({counts,width=120}:{counts:SevCounts;width?:number})=>{const tot=sevTotal(counts);if(!tot)return <span style={{fontSize:11,color:C.ok,display:"inline-flex",alignItems:"center",gap:5}}><span style={{width:6,height:6,borderRadius:"50%",background:C.ok,display:"inline-block"}}/>clean</span>;const segs=SEVK.filter(k=>counts[k]).map(k=>({k,w:(counts[k]||0)/tot*100,col:(SEV_STYLE as any)[k]?.solid||C.tt}));const title=SEVK.filter(k=>counts[k]).map(k=>`${counts[k]} ${k}`).join(" · ");return <span title={title} style={{display:"flex",height:7,width,borderRadius:4,overflow:"hidden",background:C.surface,flexShrink:0}}>{segs.map((s,i)=><span key={i} style={{width:s.w+"%",background:s.col}}/>)}</span>;};
  const Findings=({counts,exploited}:{counts:SevCounts;exploited:number|null})=>{const tot=sevTotal(counts);return <span style={{display:"inline-flex",justifyContent:"flex-end",alignItems:"center",gap:8,fontSize:13,color:C.ts,minWidth:52}}><ExpBadge n={exploited}/><span>{tot}</span></span>;};
  if(selProd){
    const p=products.find(x=>x.product_id===selProd);
    if(!p)return <div style={{color:C.ts}}>Product not found. <button style={btn} onClick={()=>setSelProd(null)}>Back</button></div>;
    const cs=compsOf(selProd);const ss=srcOfProd(selProd);const rp=rollup(ss);
    return(<div>
      <button style={{...btn,marginBottom:14}} onClick={()=>{setSelProd(null);setExpComp(null);}}>← Products</button>
      <div style={{border:bd,borderRadius:12,background:C.surface2,padding:"14px 16px",marginBottom:14,display:"flex",alignItems:"center",gap:12,flexWrap:"wrap"}}>
        <NavIcon id="box" size={24} color={C.acc}/>
        <div style={{flex:1,minWidth:200}}><div style={{fontSize:17,fontWeight:700,color:C.tp}}>{p.name}{p.version?<span style={{fontSize:13,fontWeight:400,color:C.tt,marginLeft:8}}>{p.version}</span>:null}</div><div style={{fontSize:12.5,color:C.tt,marginTop:2}}>{cs.length} components · {ss.length} sources</div>{p.description?<div style={{fontSize:12.5,color:C.ts,marginTop:6}}>{p.description}</div>:null}</div>
        <ExpBadge n={rp.exploited}/><SevBadges counts={rp.counts} compact unmatched={rp.unmatched}/>
        <button style={{...btn,color:"#fca5a5",borderColor:"rgba(248,113,113,0.4)"}} onClick={()=>delProduct(selProd)}>Delete</button>
      </div>
      <div style={{display:"flex",alignItems:"center",justifyContent:"space-between",marginBottom:8}}><div style={{fontSize:12,color:C.tt,letterSpacing:"0.06em"}}>COMPONENTS</div><button style={btnP} onClick={()=>setNcForm({name:"",type:""})}>+ New component</button></div>
      {ncForm&&<div style={{border:bd,borderRadius:10,background:C.surface,padding:12,marginBottom:10,display:"flex",gap:8,alignItems:"center",flexWrap:"wrap"}}><input autoFocus placeholder="Component name *" style={{...inp,flex:1,minWidth:180}} value={ncForm.name} onChange={e=>{const v=e.target.value;setNcForm(f=>f?{...f,name:v}:f);}}/><input placeholder="type (service, library…)" style={{...inp,width:200}} value={ncForm.type} onChange={e=>{const v=e.target.value;setNcForm(f=>f?{...f,type:v}:f);}}/><button disabled={busy} style={btnP} onClick={()=>createComponent(selProd)}>{busy?"…":"Add"}</button><button style={btn} onClick={()=>setNcForm(null)}>Cancel</button></div>}
      <div style={{border:bd,borderRadius:12,overflow:"hidden",background:C.surface2}}>
        {cs.length===0?<div style={{padding:"28px",textAlign:"center",color:C.tt,fontSize:13}}>No components yet. Add one, then assign sources to it.</div>:cs.map((c,ci)=>{const cid=c.component_id;const csrc=srcOfComp(cid);const cr=rollup(csrc);const open=expComp===cid;return(<div key={cid} style={{borderTop:ci?bd:"none"}}>
          <div onClick={()=>setExpComp(open?null:cid)} style={{display:"flex",alignItems:"center",gap:10,padding:"11px 13px",cursor:"pointer",background:open?C.surface:"transparent"}}>
            <span style={{color:C.tt,fontSize:11,display:"inline-block",transform:open?"rotate(90deg)":"none",transition:"transform .1s"}}>▶</span>
            <NavIcon id="component" size={16} color={C.ts}/>
            <span data-testid="product-component-name" style={{fontWeight:600,color:C.tp}}>{c.name}</span>{c.type?<span style={{fontSize:11,color:C.tt,background:C.surface,border:bd,borderRadius:4,padding:"1px 7px"}}>{c.type}</span>:null}
            <span style={{fontSize:12,color:C.tt}}>· {csrc.length} sources</span>
            <span style={{marginLeft:"auto",display:"flex",gap:8,alignItems:"center"}}><ExpBadge n={cr.exploited}/><SevBadges counts={cr.counts} compact unmatched={cr.unmatched}/></span>
          </div>
          {open&&<div style={{padding:"6px 13px 13px 34px",display:"flex",flexDirection:"column",gap:6}}>
            {csrc.length===0?<div style={{fontSize:12.5,color:C.tt,padding:"4px 0"}}>No sources assigned.</div>:csrc.map(sid=>{const s=srcMap[sid];const sv=rollup([sid]);return(<div key={sid} style={{display:"flex",alignItems:"center",gap:8,fontSize:12.5,border:bd,borderRadius:8,background:C.surface,padding:"7px 10px"}}><NavIcon id={s?.kind==="upload"?"upload":"github"} size={14} color={C.tt}/><span onClick={()=>onPickSource(sid)} style={{color:C.tp,cursor:"pointer",textDecoration:"underline",textDecorationColor:C.bd}}>{s?s.label:sid}</span><span style={{fontSize:11,color:C.tt,background:C.surface2,border:bd,borderRadius:4,padding:"1px 6px"}}>{s?.kind||"?"}</span><span style={{marginLeft:"auto",display:"flex",gap:8,alignItems:"center"}}><ExpBadge n={sv.exploited}/><SevBadges counts={sv.counts} compact unmatched={sv.unmatched}/></span><span onClick={()=>unassign(sid)} title="Unassign" style={{color:C.tt,cursor:"pointer",fontSize:14,marginLeft:6}}>✕</span></div>);})}
            {assignFor===cid?<div style={{display:"flex",gap:8,alignItems:"center",marginTop:2}}><select style={{...inp,width:"auto",flex:1}} defaultValue="" onChange={e=>{if(e.target.value)assignSource(cid,selProd,e.target.value);}}><option value="">Select a source…</option>{unassigned.map(s=><option key={s.id} value={s.id}>{s.label} ({s.kind})</option>)}</select><button style={btn} onClick={()=>setAssignFor(null)}>Done</button></div>:<button style={{...btn,alignSelf:"flex-start",marginTop:2,display:"inline-flex",alignItems:"center",gap:6}} onClick={()=>setAssignFor(cid)}><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>Assign source</button>}
            <button style={{...btn,alignSelf:"flex-start",color:"#fca5a5",borderColor:"rgba(248,113,113,0.4)",marginTop:2,display:"inline-flex",alignItems:"center",gap:6}} onClick={()=>delComponent(cid)}><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>Delete component</button>
          </div>}
        </div>);})}
      </div>
      {msg&&<div style={{color:C.dng,fontSize:12,marginTop:8}}>{msg}</div>}
    </div>);
  }
  return(<div>
    <div style={{display:"flex",alignItems:"flex-end",justifyContent:"space-between",gap:12,marginBottom:20,flexWrap:"wrap"}}>
      <div><div style={{fontSize:22,fontWeight:700,color:C.tp,marginBottom:4}}>Products</div><div style={{fontSize:13,color:C.tt}}>{products.length} products · {comps.length} components · {assigns.length} assigned sources</div></div>
      <button style={btnP} onClick={()=>setNpForm({name:"",version:"",description:""})}>+ New product</button>
    </div>
    {npForm&&<div style={{border:bd,borderRadius:12,background:C.surface,padding:14,marginBottom:16}}>
      <div style={{fontSize:14,fontWeight:600,color:C.tp,marginBottom:10}}>New product</div>
      <div style={{display:"grid",gridTemplateColumns:"1fr 160px",gap:10,marginBottom:10}}><input autoFocus placeholder="Name *" style={inp} value={npForm.name} onChange={e=>{const v=e.target.value;setNpForm(f=>f?{...f,name:v}:f);}}/><input placeholder="Version" style={inp} value={npForm.version} onChange={e=>{const v=e.target.value;setNpForm(f=>f?{...f,version:v}:f);}}/></div>
      <input placeholder="Description" style={{...inp,marginBottom:10}} value={npForm.description} onChange={e=>{const v=e.target.value;setNpForm(f=>f?{...f,description:v}:f);}}/>
      <div style={{display:"flex",gap:8,justifyContent:"flex-end"}}><button style={btn} onClick={()=>setNpForm(null)}>Cancel</button><button disabled={busy} style={btnP} onClick={createProduct}>{busy?"Saving…":"Create product"}</button></div>
      {msg&&<div style={{color:C.dng,fontSize:12,marginTop:8}}>{msg}</div>}
    </div>}
    {products.length===0&&!npForm?<div style={{border:`1px dashed ${C.bd}`,borderRadius:12,padding:"40px",textAlign:"center",color:C.tt}}>No products yet. Create one to group your sources into components.</div>:
    <div style={{display:"grid",gridTemplateColumns:"repeat(2,minmax(0,1fr))",gap:16}}><style>{".prod-card{transition:transform .12s,box-shadow .12s;box-shadow:0 1px 2px rgba(0,0,0,0.06),0 6px 16px rgba(0,0,0,0.09)}.prod-card:hover{transform:translateY(-3px);box-shadow:0 2px 4px rgba(0,0,0,0.08),0 12px 28px rgba(0,0,0,0.14)}"}</style>
      {products.map(p=>{const cs=compsOf(p.product_id);const ss=srcOfProd(p.product_id);const rp=rollup(ss);const worst=rp.counts.critical?(SEV_STYLE as any).critical.solid:rp.counts.high?(SEV_STYLE as any).high.solid:rp.counts.medium?(SEV_STYLE as any).medium.solid:rp.counts.low?(SEV_STYLE as any).low.solid:rp.unmatched?C.tt:C.ok;return(<div key={p.product_id} className="prod-card" onClick={()=>setSelProd(p.product_id)} style={{borderLeft:`4px solid ${worst}`,borderRadius:"0 12px 12px 0",background:C.surface2,padding:"16px 18px",cursor:"pointer"}}>
        <div style={{display:"flex",alignItems:"center",gap:9,marginBottom:8}}><NavIcon id="box" size={19} color={C.acc}/><div style={{fontSize:15.5,fontWeight:700,color:C.tp}}>{p.name}</div>{p.version?<span style={{fontSize:12,color:C.tt}}>{p.version}</span>:null}</div>
        <div style={{fontSize:12.5,color:C.tt,marginBottom:10}}>{cs.length} components · {ss.length} sources</div>
        <div style={{display:"flex",flexWrap:"wrap",gap:6,alignItems:"center"}}><ExpBadge n={rp.exploited}/>{Object.keys(rp.counts).length>0||rp.unmatched?<SevBadges counts={rp.counts} compact unmatched={rp.unmatched}/>:<span style={{fontSize:12,color:C.ok}}>no findings</span>}</div>
      </div>);})}
      <div onClick={()=>setNpForm({name:"",version:"",description:""})} style={{border:`1px dashed ${C.bd}`,borderRadius:12,padding:"15px 16px",cursor:"pointer",display:"flex",alignItems:"center",justifyContent:"center",gap:8,color:C.tt,minHeight:96}}>+ New product</div>
    </div>}
    {msg&&!npForm&&<div style={{color:C.dng,fontSize:12,marginTop:8}}>{msg}</div>}
  </div>);
}

// ── Nav ───────────────────────────────────────────────────────────
// NavPage and NAV_ITEMS, the sections, are app/lib/homeSections.ts (T2036).
function NavIcon({id,size=18,color}:{id:string;size?:number;color?:string}){
  const c=color||C.ts;const common={width:size,height:size,viewBox:"0 0 24 24",fill:"none",stroke:c,strokeWidth:1.8,strokeLinecap:"round" as const,strokeLinejoin:"round" as const};
  if(id==="grid")return<svg {...common}><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>;
  if(id==="repo")return<svg {...common}><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>;
  if(id==="box")return<svg {...common}><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><polyline points="3.27 6.96 12 12.01 20.73 6.96"/><line x1="12" y1="22.08" x2="12" y2="12"/></svg>;
  if(id==="component")return<svg {...common}><path d="M12 2l3.5 3.5L12 9 8.5 5.5z"/><path d="M12 15l3.5 3.5L12 22l-3.5-3.5z"/><path d="M5 8.5L8.5 12 5 15.5 1.5 12z"/><path d="M19 8.5L22.5 12 19 15.5 15.5 12z"/></svg>;
  if(id==="github")return<svg {...common}><path d="M9 19c-5 1.5-5-2.5-7-3m14 6v-3.87a3.37 3.37 0 0 0-.94-2.61c3.14-.35 6.44-1.54 6.44-7A5.44 5.44 0 0 0 20 4.77 5.07 5.07 0 0 0 19.91 1S18.73.65 16 2.48a13.38 13.38 0 0 0-7 0C6.27.65 5.09 1 5.09 1A5.07 5.07 0 0 0 5 4.77a5.44 5.44 0 0 0-1.5 3.78c0 5.42 3.3 6.61 6.44 7A3.37 3.37 0 0 0 9 21.13V23"/></svg>;
  if(id==="plus")return<svg {...common}><circle cx="12" cy="12" r="9"/><line x1="12" y1="8" x2="12" y2="16"/><line x1="8" y1="12" x2="16" y2="12"/></svg>;
  if(id==="shield")return<svg {...common}><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>;
  if(id==="flame")return<svg {...common}><path d="M12 2C9 6 6 8 6 13a6 6 0 0 0 12 0c0-2-1-4-3-6 0 2-1 3-2 3 1-3-1-6-1-8z"/></svg>;
  if(id==="tree")return<svg {...common}><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75"/></svg>;
  if(id==="check")return<svg {...common}><path d="M9 11l3 3L20 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/></svg>;
  if(id==="settings")return<svg {...common}><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>;
  if(id==="rss")return<svg {...common}><path d="M4 11a9 9 0 0 1 9 9"/><path d="M4 4a16 16 0 0 1 16 16"/><circle cx="5" cy="19" r="1"/></svg>;
  if(id==="download")return<svg {...common}><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>;
  if(id==="upload")return<svg {...common}><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>;
  return<svg {...common}><circle cx="12" cy="12" r="4"/></svg>;
}
const FEED_NAMES:Record<string,string>={epss:"EPSS",kev:"CISA KEV",enisa:"ENISA EUVD"};
// Platform REQ-005 D318 (7): a feed that cannot be read says so on every page, so no CVE reads as
// "not exploited" or "no EPSS score" because its feed did not answer.
function FeedsUnavailable({down}:{down:Record<string,string>}){
  const keys=Object.keys(down);if(keys.length===0)return null;
  return(<div role="alert" data-testid="feeds-unavailable" style={{background:"rgba(251,191,36,0.10)",border:"1px solid rgba(251,191,36,0.35)",borderRadius:10,padding:"10px 14px",marginBottom:16,fontSize:12.5,color:C.tp}}>
    {keys.map(k=><div key={k} data-testid={`feed-unavailable-${k}`}>{FEED_NAMES[k]??k} is unavailable: {down[k]}. Its exploited and score marks are missing until it answers; asked again every minute.</div>)}
  </div>);
}
function PlaceholderPage({title,subtitle}:{title:string;subtitle:string}){return<div style={{display:"flex",flexDirection:"column",alignItems:"center",justifyContent:"center",minHeight:400,gap:16}}><div style={{width:64,height:64,borderRadius:16,background:C.surface2,border:`1px solid ${C.bd}`,display:"flex",alignItems:"center",justifyContent:"center"}}><svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke={C.acc} strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg></div><div style={{fontSize:20,fontWeight:600,color:C.tp}}>{title}</div><div style={{fontSize:13,color:C.tt,textAlign:"center",maxWidth:320}}>{subtitle}</div><div style={{fontSize:11,color:C.acc,background:"rgba(91,157,255,0.1)",border:`1px solid rgba(91,157,255,0.25)`,padding:"6px 14px",borderRadius:20}}>Coming in next step</div></div>;}

// ── Root ──────────────────────────────────────────────────────────
// ── Threat Intel (triage) ─────────────────────────────────────────
function tiDays(iso?:string|null):number|null{if(!iso)return null;const t=new Date(iso).getTime();if(!isFinite(t))return null;return Math.ceil((t-Date.now())/86400000);}
function ThreatIntelPage({natsClient,vulns,pkgs,metaByScan,connected,kev7Lookup,enisaLookup,epssLookup,feedDown,kev7Checked,epssChecked,enisaChecked,exWait}:{exWait:string;natsClient:any;vulns:VulnRow[];pkgs:PkgRow[];metaByScan:Record<string,MetaRow>;connected:boolean;kev7Lookup:Record<string,Kev7Row>;enisaLookup:Record<string,EnisaRow>;epssLookup:Record<string,EpssRow>;feedDown:Record<string,string>;kev7Checked:boolean;epssChecked:boolean;enisaChecked:boolean;}){
  const nameOf=sourceName;
  const notMatched=useMemo(()=>vulnCoverage(metaByScan),[metaByScan]);
  const HIGH=0.5;const[showDefer,setShowDefer]=useState(false);const[hov,setHov]=useState<any>(null);
  // Feed freshness: the platform's write time (_system_ts) of the newest row, and nothing else —
  // never a feed column such as dateAdded. A feed read through the reference organisation answers
  // its rows without it (platform REQ-005 D318 (10), results only): that feed is left out here.
  // A feed read with no rows says so in plain words (T2124); one that did not answer is left out
  // A read that is refused or times out says "<feed> unavailable" here (the band above the page shows
  // only the CVE passes' failures). Read when the page opens, again whenever the set of unavailable
  // feeds changes (a feed went down or came back, D318 (7)), and a minute after a refused or empty read, on the
  // page's own timer (T2161).
  const[fresh,setFresh]=useState<{epss?:number;kev?:number;enisa?:number}>({});
  const[readEmpty,setReadEmpty]=useState<string[]>([]);
  const[readDown,setReadDown]=useState<string[]>([]);
  const[readTick,setReadTick]=useState(0);
  const readRetry=useRef<FeedRetry|null>(null);
  useEffect(()=>{const r=makeFeedRetry(()=>setReadTick(t=>t+1));readRetry.current=r;return()=>{r.clear();readRetry.current=null;};},[]);
  const downKey=Object.keys(feedDown).sort().join(",");
  useEffect(()=>{if(!natsClient?.queryData)return;let live=true;
    const q=(ts:string)=>newestRowState(()=>natsClient.queryData({tablespaceXUID:ts,queryType:"ast_rows",query:{filter:null,order_by:[{target:{field:"_system_ts"},direction:"DESC"}],limit:1}}));
    (async()=>{const st={epss:await q(EPSS_TS),kev:await q(KEV7_TS),enisa:await q(ENISA_TS)};if(!live)return;
      const ms=(k:keyof typeof st)=>{const x=st[k];return x.kind==="time"?x.ms:undefined;};
      const keys=["epss","kev","enisa"] as const;
      setFresh({epss:ms("epss"),kev:ms("kev"),enisa:ms("enisa")});
      const empty=keys.filter(k=>st[k].kind==="empty");setReadEmpty(empty);
      const down=keys.filter(k=>st[k].kind==="unavailable");setReadDown(down);
      if(down.length>0||empty.length>0)readRetry.current?.schedule();})();
    return()=>{live=false;};
  },[natsClient,downKey,readTick]);
  // A feed that gave a finding a row holds rows, whatever its newest-row read said a moment before (the daily fetch).
  const gave:Record<string,object>={epss:epssLookup,kev:kev7Lookup,enisa:enisaLookup};
  const emptyFeeds=readEmpty.filter(k=>Object.keys(gave[k]).length===0);
  const FEED_LABEL:Record<string,string>={epss:"EPSS",kev:"CISA KEV",enisa:"ENISA"};
  // No all-clear while CISA KEV, EPSS or ENISA EUVD is unavailable, not yet asked about every CVE, or holds no rows
  // (REQ-002 R-108, the product owner's answer A, T2189).
  const ORDER=["epss","kev","enisa"];
  const unranked=allClearHold({
    unavailable:ORDER.filter(k=>k in feedDown||readDown.includes(k)).map(k=>FEED_NAMES[k]),
    unchecked:[...(!epssChecked?["epss"]:[]),...(!kev7Checked?["kev"]:[]),...(!enisaChecked?["enisa"]:[])].map(k=>FEED_NAMES[k]),
    empty:emptyFeeds.map(k=>FEED_NAMES[k]),
  });
  const ago=(ms?:number)=>{if(ms==null)return null;const s=Math.max(0,(Date.now()-ms)/1000);if(s<90)return"just now";const m=s/60;if(m<90)return`${Math.round(m)}m ago`;const h=m/60;if(h<36)return`${Math.round(h)}h ago`;return`${Math.round(h/24)}d ago`;};
  const pkgIdToScan=useMemo(()=>{const m:Record<string,string>={};for(const p of pkgs)if(p.pkg_id&&p.source_url)m[p.pkg_id]=p.source_url;return m;},[pkgs]);
  const aggs=useMemo(()=>{
    // One entry per CVE behind the rows (rowsByCve, cvesFrom; R-107, T2302): a row under two CVEs is under both.
    const by=new Map<string,any>();
    for(const [cve,rows] of rowsByCve(vulns)){
      const k7=kev7Lookup[cve],en=enisaLookup[cve],ep=epssLookup[cve];
      const a:any={cve,score:0,epss:ep?.epss_score?parseFloat(ep.epss_score):(en?.epss?parseFloat(en.epss):0),pct:ep?.percentile?parseFloat(ep.percentile):NaN,kev:!!(k7||en),due:k7?.due_date||null,vendor:k7?.vendor||"",since:en?.exploited_since||"",scans:new Set<string>()};
      for(const v of rows){
        const scan=(v.source_url||pkgIdToScan[v.pkg_id||""]||"").trim();
        const sc=parseFloat(v.score||"");if(isFinite(sc))a.score=Math.max(a.score,sc);
        if(scan)a.scans.add(scan);
      }
      by.set(cve,a);
    }
    return[...by.values()].map(a=>({...a,repos:[...a.scans].map((s:string)=>nameOf(metaByScan[s]?.source_url||s))}));
  },[vulns,pkgIdToScan,kev7Lookup,enisaLookup,epssLookup,metaByScan]);
  const kev=useMemo(()=>aggs.filter(a=>a.kev).sort((x,y)=>((tiDays(x.due)??9e9)-(tiDays(y.due)??9e9))||y.score-x.score),[aggs]);
  const high=useMemo(()=>aggs.filter(a=>!a.kev&&a.epss>=HIGH).sort((x,y)=>y.epss-x.epss),[aggs]);
  const highEpssAll=useMemo(()=>aggs.filter(a=>a.epss>=HIGH).length,[aggs]);
  const defer=useMemo(()=>aggs.filter(a=>!a.kev&&a.epss<HIGH).sort((x,y)=>y.score-x.score),[aggs]);
  const onDeadline=kev.filter(a=>tiDays(a.due)!==null).length;

  const W=760,P=46,H=380;const sx=(s:number)=>P+(Math.max(0,Math.min(10,s))/10)*(W-2*P);const sy=(e:number)=>H-P-Math.max(0,Math.min(1,e))*(H-2*P);
  const dotColor=(a:any)=>a.kev?C.dng:a.epss>=HIGH?C.kev:C.tt;
  const stat=(label:string,value:any,tone?:string,wait?:string)=>(<div data-testid={wait?"ti-exploited-wait":undefined} title={wait} style={{background:C.surface,border:`1px solid ${tone||C.bd}`,borderRadius:10,padding:"12px 16px",minWidth:120,flex:1}}><div style={{fontSize:26,fontWeight:700,lineHeight:1,color:tone||C.tp,fontVariantNumeric:"tabular-nums"}}>{value}</div><div style={{fontSize:10.5,color:C.ts,marginTop:6,textTransform:"uppercase",letterSpacing:"0.4px"}}>{label}</div></div>);
  const arrow=()=>(<span style={{color:C.tt,fontSize:18,alignSelf:"center"}}>→</span>);
  const qrow=(a:any,tier:"kev"|"high"|"defer")=>{const d=tiDays(a.due);const bar=tier==="kev"?C.dng:tier==="high"?C.kev:C.tt;const tag=tier==="kev"?"EXPLOITED":tier==="high"?"LIKELY":"DEFER";
    return(<div key={a.cve} style={{display:"grid",gridTemplateColumns:"92px minmax(130px,1.2fr) 2fr auto auto auto",alignItems:"center",gap:12,padding:"9px 12px",border:`1px solid ${C.bd}`,borderLeft:`3px solid ${bar}`,borderRadius:8,fontSize:13,opacity:tier==="defer"?0.55:1}}>
      <span style={{fontSize:10,fontWeight:700,letterSpacing:"0.5px",padding:"3px 6px",borderRadius:4,textAlign:"center",background:bar,color:"#0b0f18"}}>{tag}</span>
      <span style={{fontFamily:"monospace",fontWeight:600,color:C.tp}}>{a.cve}</span>
      <span style={{color:C.ts,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}} title={a.repos.join(", ")}>{a.repos.join(", ")||"unknown"}</span>
      <span style={{color:C.ts,fontSize:12,fontVariantNumeric:"tabular-nums"}}>CVSS {a.score.toFixed(1)}</span>
      <span style={{color:C.ts,fontSize:12,fontVariantNumeric:"tabular-nums"}}>EPSS {(a.epss*100).toFixed(0)}%</span>
      <span style={{fontSize:12,color:tier==="kev"&&d!==null&&d<0?C.dng:C.tt,textAlign:"right",minWidth:74}}>{tier==="kev"?(a.due?(d===null?a.due:d<0?`${-d}d over`:`${d}d left`):"no date"):""}</span>
    </div>);};

  return(
    <div>
      <div style={{fontSize:22,fontWeight:700,color:C.tp,marginBottom:4}}>Threat Intel</div>
      <div style={{fontSize:13,color:C.ts,marginBottom:10}}>Which of these is actually on fire — and where it lives.</div>
      <div style={{display:"flex",gap:16,flexWrap:"wrap",alignItems:"center",marginBottom:18,fontSize:11.5,color:C.tt}}>
        {(fresh.epss!=null||fresh.kev!=null||fresh.enisa!=null||emptyFeeds.length>0||readDown.length>0)&&<span style={{fontWeight:600,letterSpacing:"0.5px",color:C.ts}}>FEEDS</span>}
        {[{k:"EPSS",v:fresh.epss},{k:"CISA KEV",v:fresh.kev},{k:"ENISA",v:fresh.enisa}].filter(f=>f.v!=null).map(f=>{const t=ago(f.v);return(
          <span key={f.k} style={{display:"inline-flex",alignItems:"center",gap:5}}>
            <span style={{width:6,height:6,borderRadius:"50%",background:t?C.ok:C.tt,display:"inline-block"}}/>
            <span style={{color:C.ts,fontWeight:500}}>{f.k}</span> updated {t||"—"}
          </span>);})}
        {emptyFeeds.map(k=>(
          <span key={k} data-testid={`feed-empty-${k}`} style={{display:"inline-flex",alignItems:"center",gap:5}}>
            <span style={{width:6,height:6,borderRadius:"50%",background:C.tt,display:"inline-block"}}/>
            <span style={{color:C.ts,fontWeight:500}}>{FEED_LABEL[k]}</span> no rows yet
          </span>))}
        {readDown.map(k=>(
          <span key={k} data-testid={`feed-read-unavailable-${k}`} style={{display:"inline-flex",alignItems:"center",gap:5}}>
            <span style={{width:6,height:6,borderRadius:"50%",background:C.tt,display:"inline-block"}}/>
            <span style={{color:C.ts,fontWeight:500}}>{FEED_LABEL[k]}</span> unavailable
          </span>))}
      </div>

      {!connected&&<div style={{background:C.surface,border:`1px solid ${C.bd}`,borderRadius:8,padding:"10px 14px",marginBottom:14,fontSize:13,color:C.ts}}>Connecting to the edge and loading scan data…</div>}
      {connected&&aggs.length===0&&(()=>{const e=threatIntelEmpty({findings:vulns.length,notMatched});return<div data-testid={e.noCves?"ti-no-cves":undefined} style={{background:C.surface,border:`1px solid ${C.bd}`,borderRadius:8,padding:"10px 14px",marginBottom:14,fontSize:13,color:C.ts}}>{e.words}</div>;})()}

      {/* Funnel */}
      <div style={{display:"flex",alignItems:"stretch",gap:10,flexWrap:"wrap",marginBottom:18}}>
        {stat("CVEs in scope",aggs.length||"—")}
        {arrow()}
        {/* R-108, T2214: no count, 0 included, while CISA KEV or ENISA EUVD is unavailable or unchecked */}
        {exWait&&aggs.length>0?stat("actively exploited (KEV)","…",undefined,exWait):stat("actively exploited (KEV)",kev.length||"—",kev.length>0?C.dng:undefined)}
        {arrow()}
        {stat(`EPSS ≥ 50%`,highEpssAll||"—",highEpssAll>0?C.kev:undefined)}
        {arrow()}
        {stat("on a CISA deadline",onDeadline||"—",onDeadline>0?C.dng:undefined)}
      </div>

      {/* At-risk banner */}
      {kev.length>0&&(
        <div style={{background:"rgba(248,113,113,0.08)",border:`1px solid ${C.dng}`,borderRadius:12,padding:"14px 16px",marginBottom:18}}>
          <div style={{color:"#fca5a5",fontWeight:700,fontSize:14,marginBottom:10,display:"flex",alignItems:"center",gap:8}}><FlameIcon size={15} color={C.kev}/>{exWait?"… actively exploited CVEs are":`${kev.length} actively exploited ${kev.length===1?"CVE is":"CVEs are"}`} in your repos — fix these first</div>
          <div style={{display:"flex",flexDirection:"column",gap:7}}>
            {kev.map(a=>{const d=tiDays(a.due);return(
              <div key={a.cve} style={{display:"flex",alignItems:"center",gap:10,fontSize:13,flexWrap:"wrap"}}>
                <span style={{fontFamily:"monospace",fontWeight:600,color:C.tp,minWidth:150}}>{a.cve}</span>
                <span style={{color:C.tt}}>▸</span>
                <span style={{color:C.tp}}>📁 {a.repos.join(", ")||"unknown"}</span>
                {a.due&&<span style={{marginLeft:"auto",color:d!==null&&d<0?C.dng:C.kev,fontWeight:d!==null&&d<0?700:500}}>{d===null?`CISA due ${a.due}`:d<0?`${-d}d overdue`:`due in ${d}d`}</span>}
              </div>);})}
          </div>
        </div>
      )}

      {/* Scatter */}
      <div style={{background:C.surface,border:`1px solid ${C.bd}`,borderRadius:12,padding:"14px 16px",marginBottom:18,position:"relative"}}>
        <div style={{fontSize:12,color:C.ts,marginBottom:6}}>Why this order — CVSS is the axis everyone sorts by; EPSS (height) and KEV (shape) change the answer.</div>
        <div style={{position:"absolute",top:12,right:16,fontSize:12,textAlign:"right",minHeight:34}}>
          {hov?(<><div style={{fontFamily:"monospace",fontWeight:600,color:C.tp}}>{hov.cve}{hov.kev?" · KEV":""}</div><div style={{color:C.ts}}>{hov.repos.join(", ")||"unknown"} · CVSS {hov.score.toFixed(1)} · EPSS {(hov.epss*100).toFixed(0)}%</div></>):<div style={{color:C.tt}}>hover a point</div>}
        </div>
        <svg viewBox={`0 0 ${W} ${H}`} style={{width:"100%",height:"auto"}} role="img" aria-label="CVSS vs EPSS scatter">
          <rect x={P} y={P} width={W-2*P} height={sy(HIGH)-P} fill={C.dng} opacity="0.05"/>
          <line x1={P} y1={H-P} x2={W-P} y2={H-P} stroke={C.bd2}/>
          <line x1={P} y1={P} x2={P} y2={H-P} stroke={C.bd2}/>
          <line x1={P} y1={sy(HIGH)} x2={W-P} y2={sy(HIGH)} stroke={C.kev} strokeDasharray="4 4" opacity="0.6"/>
          <text x={W-P} y={sy(HIGH)-6} textAnchor="end" fill={C.tt} fontSize="11">EPSS {HIGH}</text>
          <text x={W/2} y={H-10} textAnchor="middle" fill={C.tt} fontSize="11">CVSS severity →</text>
          <text x={16} y={H/2} textAnchor="middle" fill={C.tt} fontSize="11" transform={`rotate(-90 16 ${H/2})`}>EPSS exploit probability →</text>
          {aggs.map((a,i)=>{const cx=sx(a.score),cy=sy(a.epss),c=dotColor(a);const on=()=>setHov(a),off=()=>setHov((h:any)=>h===a?null:h);
            return a.kev
              ?<path key={i} d={`M ${cx} ${cy-6} L ${cx+6} ${cy} L ${cx} ${cy+6} L ${cx-6} ${cy} Z`} fill={c} stroke="#000" strokeOpacity="0.3" style={{cursor:"pointer"}} onMouseEnter={on} onMouseLeave={off}><title>{a.cve} · {a.repos.join(", ")}</title></path>
              :<circle key={i} cx={cx} cy={cy} r={4.5} fill={c} fillOpacity={0.85} style={{cursor:"pointer"}} onMouseEnter={on} onMouseLeave={off}><title>{a.cve} · {a.repos.join(", ")}</title></circle>;})}
        </svg>
        <div style={{display:"flex",gap:16,marginTop:8,fontSize:12,color:C.ts}}>
          <span style={{display:"flex",alignItems:"center",gap:6}}><span style={{width:9,height:9,background:C.dng,display:"inline-block",transform:"rotate(45deg)"}}/>exploited (KEV)</span>
          <span style={{display:"flex",alignItems:"center",gap:6}}><span style={{width:9,height:9,background:C.kev,display:"inline-block",borderRadius:"50%"}}/>high EPSS (≥ {HIGH})</span>
          <span style={{display:"flex",alignItems:"center",gap:6}}><span style={{width:9,height:9,background:C.tt,display:"inline-block",borderRadius:"50%"}}/>deferrable</span>
        </div>
      </div>

      {/* Ranked queue */}
      <div style={{background:C.surface,border:`1px solid ${C.bd}`,borderRadius:12,padding:"14px 16px",marginBottom:18}}>
        <div style={{fontSize:12,color:C.ts,marginBottom:12}}>The to-do list, in order.</div>
        <div style={{display:"flex",flexDirection:"column",gap:6}}>
          {kev.map(a=>qrow(a,"kev"))}
          {high.map(a=>qrow(a,"high"))}
          {defer.length>0&&<button onClick={()=>setShowDefer(s=>!s)} style={{background:"none",border:`1px dashed ${C.bd2}`,color:C.ts,borderRadius:8,padding:9,cursor:"pointer",fontSize:12}}>{showDefer?"Hide":"Show"} {defer.length} deferrable (low exploit probability)</button>}
          {showDefer&&defer.map(a=>qrow(a,"defer"))}
          {kev.length===0&&high.length===0&&aggs.length>0&&(unranked
            ?<div data-testid="feeds-unranked" style={{color:C.ts,fontSize:13,padding:8}}>{unranked}</div>
            :<div style={{color:C.ok,fontSize:13,padding:8}}>Nothing exploited or high-probability right now — the rest is deferrable.</div>)}
        </div>
      </div>
    </div>
  );
}

// ── Vulnerabilities (cross-repo flat table) ──────────────────────
const REMEDIATION_TS="taa4f359fc01540d4b177eb32393b4f94";const REM_STATUSES=["Open","In progress","Fixed","Accepted risk","False positive"];
// Analyser findings carry a kind label instead of a package (AnalyserResult, R-111).
const anKindLabel=(kind:string,ai:boolean)=>ai?"AI model":kind==="iac-dependency-vuln"?"Ansible dependency":"Ansible weakness";
function RemediationPage({vulns,pkgs,kev7Lookup,enisaLookup,epssLookup,natsClient,connected,analysers,metaByScan,exWait}:{exWait:string;metaByScan:Record<string,MetaRow>;vulns:VulnRow[];pkgs:PkgRow[];kev7Lookup:Record<string,Kev7Row>;enisaLookup:Record<string,EnisaRow>;epssLookup:Record<string,EpssRow>;natsClient:any;connected:boolean;analysers:AnalyserData;}){
  const[statusMap,setStatusMap]=useState<Record<string,string>>({});const[filter,setFilter]=useState<string>("open");const[busy,setBusy]=useState<string>("");const[scrollTop,setScrollTop]=useState(0);const scrollRef=useRef<HTMLDivElement>(null);const[srcSel,setSrcSel]=useState<string>("all");
  const nameOf=sourceName;
  const pkgById=useMemo(()=>{const m:Record<string,PkgRow>={};for(const p of pkgs)if(p.pkg_id)m[p.pkg_id]=p;return m;},[pkgs]);
  // Every status row, a page at a time by finding_key (T1945: no 20000 cap).
  const load=async()=>{try{const rows=await readAllByKey(natsClient,REMEDIATION_TS,"finding_key");const m:Record<string,string>={};for(const row of (rows as any[])){const k=String(row.finding_key||"");if(k)m[k]=String(row.status||"");}setStatusMap(m);}catch(e){}};
  useEffect(()=>{load();},[natsClient]);
  useEffect(()=>{if(scrollRef.current)scrollRef.current.scrollTop=0;setScrollTop(0);},[filter,srcSel]);
  const findings=useMemo(()=>{const seen=new Set<string>();const out:any[]=[];for(const v of vulns){const cve=String(v.cve||v.vulnerability_id||"").toUpperCase();if(!cve)continue;const su=String(v.source_url||"");const key=su+"|"+String(v.pkg_id||"")+"|"+cve;if(seen.has(key))continue;seen.add(key);const cves=cvesFrom(v);out.push({key,cve,cves,hasCve:cves.length>0,source_url:su,pkg_id:v.pkg_id,severity:v.severity,score:v.score,fixed_version:v.fixed_version});}
    // AI model and Ansible findings: keyed <kind>:<id>:<source name>:<location>; no KEV or EPSS, so they rank by severity alone.
    for(const [list,ai] of [[analysers.aiFindings,true],[analysers.ansibleFindings,false]] as [AnFinding[],boolean][])for(const f of list){const key=f.kind+":"+f.id+":"+f.scan+":"+f.location;if(seen.has(key))continue;seen.add(key);out.push({key,an:true,kindLabel:anKindLabel(f.kind,ai),cve:f.id,source_url:f.scan,pkg_id:"",severity:f.severity,score:"",fixed_version:"",title:f.title,subject:f.subject,location:f.location});}
    return out;},[vulns,analysers]);
  const statusOf=(k:string)=>statusMap[k]||"Open";
  // A row is read through the CVEs behind it (cvesFrom), so a GHSA row reads KEV, P1 and EPSS for its CVE (R-108, T2301).
  const lookOf=(f:any)=>f.an?{listed:false,epss:null}:worklistLookup(f.cves||[],kev7Lookup as any,enisaLookup as any,epssLookup as any);
  // Exploited (KEV) first, then severity, then EPSS; no exploited term while CISA KEV or ENISA EUVD is
  // unavailable, still being checked or empty (exWait), so no row moves as one answers and then the other,
  // and ranked once more when the wait ends (R-108, T2224, answer B). It follows the lookups and exWait.
  const ranked=useMemo(()=>worklistOrder(findings,(f:any)=>({analyser:!!f.an,listed:lookOf(f).listed,sev:SEV_ORDER.indexOf(sevOf(f as any)),epss:lookOf(f).epss??0}),exWait),[findings,kev7Lookup,enisaLookup,epssLookup,exWait]);
  // The same CVE in the same package can sit in several repos or uploads; each is its own row (its own
  // status), so the source is shown on every row and can be picked here.
  const sources=useMemo(()=>{const m=new Map<string,string>();for(const f of findings)if(!m.has(f.source_url))m.set(f.source_url,nameOf(f.source_url));return[...m.entries()].sort((a,b)=>a[1].localeCompare(b[1]));},[findings,nameOf]);
  const scoped=useMemo(()=>srcSel==="all"?ranked:ranked.filter((f:any)=>f.source_url===srcSel),[ranked,srcSel]);
  const shown=useMemo(()=>scoped.filter((f:any)=>{const s=statusOf(f.key);if(filter==="all")return true;if(filter==="open")return s==="Open"||s==="In progress";return s===filter;}),[scoped,statusMap,filter]);
  // Analyser findings (AI model, Ansible) come from no vulnerability matching: real counts, like hand-added ones (R-113).
  const cov=vulnCoverage(metaByScan,vulns.filter(v=>srcOf(v)==="manual").length+analysers.aiFindings.length+analysers.ansibleFindings.length);
  // kev is null while CISA KEV or ENISA EUVD is unavailable or unchecked and a scanned or hand-added finding has a CVE (R-108, T2214).
  const counts=useMemo(()=>remediationCounts(scoped.map((f:any)=>({status:statusOf(f.key),analyser:!!f.an,hasCve:!!f.hasCve,listed:lookOf(f).listed,fixed:!!String(f.fixed_version||"").trim()})),exWait),[scoped,statusMap,exWait,kev7Lookup,enisaLookup,epssLookup]);
  // The subtitle and the line above the list say the exploited ranking waits while some row in the source picked has a CVE to check (cvesFrom, as hasCve; T2224).
  const rankWait=!!exWait&&scoped.some((f:any)=>!f.an&&f.hasCve);
  const setStatus=async(f:any,val:string)=>{setBusy(f.key);const exists=statusMap[f.key]!==undefined;const row={finding_key:f.key,status:val,note:"",updated_at:new Date().toISOString().replace(/\.\d{3}Z$/,"Z")};try{await (exists?natsClient.editRecord({tablespaceXUID:REMEDIATION_TS,row}):natsClient.createRecord({tablespaceXUID:REMEDIATION_TS,row}));setStatusMap(m=>({...m,[f.key]:val}));}catch(e){console.warn("status write failed",e);}setBusy("");};
  return(<div>
    <div style={{fontSize:22,fontWeight:700,color:C.tp,marginBottom:4}}>Remediation</div>
    <div style={{fontSize:13,color:C.ts,marginBottom:16}}>Prioritized worklist — fix these first. {rankWait?"Ranked by severity then EPSS until the exploited check ends; AI model and Ansible findings by severity.":"Ranked by exploited (KEV) then severity then EPSS; AI model and Ansible findings by severity."}</div>
    <div style={{display:"grid",gridTemplateColumns:"repeat(4,minmax(0,1fr))",gap:12,marginBottom:16}}>{[["Open",counts.open,C.tp],["KEV-exploited",counts.kev,C.kev],["Fix available",counts.fix,C.ok],["Accepted risk",counts.acc,C.ts]].map(([l,v,c]:any)=><div key={l} style={{background:C.surface,borderRadius:8,padding:"12px 14px"}}><div style={{fontSize:12,color:C.ts}}>{l}</div><div data-testid={l==="KEV-exploited"?"remediation-kev-exploited":undefined} style={{fontSize:22,fontWeight:600,color:v===null?C.ts:c}}>{cov.none&&l!=="Accepted risk"?"Not matched":v===null?<span data-testid="remediation-exploited-wait" title={exWait}>…</span>:v}</div></div>)}</div>{cov.partial&&<div style={{fontSize:12,color:C.ts,margin:"-8px 0 12px"}}>{cov.partial}</div>}
    <div style={{display:"flex",gap:8,marginBottom:14,flexWrap:"wrap"}}>{([["open","Open work"],["all","All"],["Accepted risk","Accepted"],["Fixed","Fixed"],["False positive","False positive"]] as [string,string][]).map(([k,l])=>{const on=filter===k;return<button key={k} onClick={()=>setFilter(k)} style={{fontSize:12.5,padding:"6px 14px",borderRadius:999,cursor:"pointer",border:on?`1px solid ${C.acc}`:`1px solid ${C.bd}`,background:on?"rgba(91,157,255,0.14)":C.surface,color:on?C.acc:C.ts,fontWeight:500}}>{l}</button>;})}<select aria-label="Source" data-testid="remediation-source" value={srcSel} onChange={e=>setSrcSel(e.target.value)} style={{marginLeft:"auto",fontSize:12.5,padding:"6px 10px",borderRadius:6,background:C.surface,color:C.tp,border:`1px solid ${C.bd}`,cursor:"pointer",maxWidth:280}}><option value="all">All sources ({sources.length})</option>{sources.map(([su,nm])=><option key={su} value={su}>{nm}</option>)}</select></div>
    {rankWait&&<div data-testid="remediation-rank-wait" style={{fontSize:12,color:C.ts,margin:"-4px 0 10px"}}>… exploited ranking waits · {exWait}</div>}
    <div style={{border:`1px solid ${C.bd}`,borderRadius:10,overflow:"hidden"}}>
      <div style={{display:"grid",gridTemplateColumns:"46px 148px 1.5fr 1.1fr 92px 70px 56px 96px 148px",gap:10,padding:"9px 14px",background:C.surface2,fontSize:10.5,color:C.tt,letterSpacing:"0.06em"}}><span>#</span><span>CVE</span><span>PACKAGE</span><span>SOURCE</span><span>SEVERITY</span><span>EPSS</span><span>KEV</span><span>FIX</span><span>STATUS</span></div>
      {shown.length===0?<div style={{padding:"40px",textAlign:"center",color:C.tt,fontSize:13}}>{!connected?"Connecting…":cov.none?cov.words:"No findings for this filter."}</div>:(()=>{const ROW_H=46;const VH=560;const total=shown.length;const start=Math.max(0,Math.floor(scrollTop/ROW_H)-8);const end=Math.min(total,Math.ceil((scrollTop+VH)/ROW_H)+8);return(<div ref={scrollRef} onScroll={e=>setScrollTop((e.currentTarget as HTMLDivElement).scrollTop)} style={{maxHeight:VH,overflowY:"auto"}}><div style={{height:start*ROW_H}}/>{shown.slice(start,end).map((f:any)=>{const sk=sevOf(f as any);const sty=(SEV_STYLE as any)[sk];const lk=lookOf(f);const pct=lk.epss!=null?Math.round(lk.epss*100):null;const mk=worklistRow({analyser:!!f.an,cve:!!f.hasCve,severity:sk,listed:lk.listed,wait:exWait});const kev=mk.kev==="KEV";const p=pkgById[f.pkg_id||""];const st=statusOf(f.key);const prio=mk.prio;const pcol=prio==="P1"?C.dng:prio==="P2"?C.kev:C.tt;return(<div key={f.key} data-testid="remediation-row" style={{display:"grid",gridTemplateColumns:"46px 148px 1.5fr 1.1fr 92px 70px 56px 96px 148px",gap:10,padding:"0 14px",height:ROW_H,boxSizing:"border-box",borderTop:`1px solid ${C.bd}`,fontSize:12.5,alignItems:"center",overflow:"hidden"}}><span data-testid={prio==="…"?"remediation-row-prio-wait":undefined} title={prio==="…"?exWait:undefined} style={{color:pcol,fontWeight:600,fontSize:11}}>{prio}</span><span data-testid="remediation-row-id" style={{fontFamily:"ui-monospace,SFMono-Regular,Menlo,monospace",color:C.acc,fontSize:11.5,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}} title={f.cve}>{f.cve}</span>{f.an?<div style={{minWidth:0,lineHeight:1.3}}><div style={{color:C.tp,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}} title={f.title||f.subject}>{f.subject||f.title||"—"}</div><div style={{color:C.tt,fontSize:10.5,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}} title={f.location}><span style={{color:C.teal}}>{f.kindLabel}</span>{f.location?" · "+f.location:""}</div></div>:<div style={{minWidth:0,lineHeight:1.3}}><div style={{color:C.tp,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}} title={p?p.name:f.pkg_id}>{p?(p.name+(p.version?" "+p.version:"")):f.pkg_id}</div>{p?.location&&<div style={{color:C.tt,fontSize:10.5,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}} title={p.location}>{p.location}</div>}</div>}{(()=>{const k=srcOf({source_url:f.source_url,pkg_id:f.pkg_id});const nm=k==="manual"&&!f.source_url?"Manual entries":nameOf(f.source_url);return<div style={{minWidth:0,lineHeight:1.3}}><div style={{color:C.ts,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}} title={f.source_url||nm}>{nm}</div><div style={{color:C.tt,fontSize:10}}>{k}</div></div>;})()}<span>{sty?<span style={{background:sty.solid,color:sty.solidText,fontSize:10,fontWeight:600,padding:"2px 7px",borderRadius:4}}>{sty.label}</span>:<span style={{color:C.tt}}>—</span>}</span><span style={{color:C.ts,fontSize:12}}>{pct!=null?pct+"%":"—"}</span><span data-testid="remediation-row-kev">{kev?<span style={{color:C.kev,fontWeight:600,fontSize:11}}>KEV</span>:mk.kev==="…"?<span data-testid="remediation-row-kev-wait" title={exWait} style={{color:C.tt}}>…</span>:<span style={{color:C.tt}}>—</span>}</span><span style={{color:f.fixed_version?C.ok:C.tt,fontFamily:"ui-monospace,SFMono-Regular,Menlo,monospace",fontSize:11}}>{f.fixed_version||"—"}</span><span><select value={st} disabled={busy===f.key} onChange={e=>setStatus(f,e.target.value)} style={{fontSize:12,padding:"5px 8px",borderRadius:6,background:C.surface,color:C.tp,border:`1px solid ${C.bd}`,cursor:"pointer",width:"100%"}}>{REM_STATUSES.map(s=><option key={s} value={s}>{s}</option>)}</select></span></div>);})}<div style={{height:(total-end)*ROW_H}}/></div>);})()}
    </div>
  </div>);
}
function VulnsPage({vulns,pkgs,metaByScan,scanNames,connected,kev7Lookup,enisaLookup,epssLookup,exWait}:{exWait:string;vulns:VulnRow[];pkgs:PkgRow[];metaByScan:Record<string,MetaRow>;scanNames:string[];connected:boolean;kev7Lookup:Record<string,Kev7Row>;enisaLookup:Record<string,EnisaRow>;epssLookup:Record<string,EpssRow>;}){
  const M=useMemo(()=>scopeMetrics(vulns,kev7Lookup,enisaLookup,epssLookup),[vulns,kev7Lookup,enisaLookup,epssLookup]);
  const cov=vulnCoverage(metaByScan,vulns.filter(v=>srcOf(v)==="manual").length);
  const nameOf=sourceName;
  const pkgById=useMemo(()=>{const m:Record<string,PkgRow>={};for(const p of pkgs)if(p.pkg_id)m[p.pkg_id]=p;return m;},[pkgs]);
  const pkgIdToScan=useMemo(()=>{const m:Record<string,string>={};for(const p of pkgs)if(p.pkg_id&&p.source_url)m[p.pkg_id]=p.source_url;return m;},[pkgs]);
  const aggs=useMemo(()=>{
    const by=new Map<string,any>();
    for(const v of vulns){
      const id=(v.cve||v.vulnerability_id||"").toUpperCase();if(!id)continue;
      const scan=(v.source_url||pkgIdToScan[v.pkg_id||""]||"").trim();const p=pkgById[v.pkg_id||""];const fix=(v.fixed_version||"").trim();const sc=parseFloat(v.score||"0");
      let a=by.get(id);
      if(!a){a={id,cve:v.cve||v.vulnerability_id||id,sev:sevOf(v),score:isFinite(sc)?sc:0,epss:0,kev:false,cisa:false,enisa:false,cves:new Set<string>(),desc:v.description||"",occ:[] as any[],repos:new Set<string>(),srcTypes:new Set<string>(),fixable:0};by.set(id,a);}
      for(const c of cvesFrom(v))a.cves.add(c);
      if(isFinite(sc)&&sc>a.score){a.score=sc;a.sev=sevOf(v);}
      if(!a.desc&&v.description)a.desc=v.description;
      a.occ.push({repo:scan,repoLabel:nameOf(metaByScan[scan]?.source_url||scan),pkg:p?.name||v.pkg_id||"?",version:p?.version||"",path:p?.location||"",fix,ci:ciContext(p)});
      if(scan)a.repos.add(scan);a.srcTypes.add(srcOf(v));if(fix)a.fixable++;
    }
    // An entry's marks read the CVEs behind all of its rows (their union; cvesFrom, R-107, T2302), once the rows are grouped.
    for(const a of by.values()){const cs=[...a.cves] as string[];const k7=listedRow(cs,kev7Lookup),en=listedRow(cs,enisaLookup),ep=topEpssRow(cs,epssLookup);a.cves=cs;a.epss=ep?.epss_score?parseFloat(ep.epss_score):(en?.epss?parseFloat(en.epss):0);a.kev=!!(k7||en);a.cisa=!!k7;a.enisa=!!en;}
    return [...by.values()];
  },[vulns,pkgById,pkgIdToScan,kev7Lookup,enisaLookup,epssLookup,metaByScan]);

  const[q,setQ]=useState("");const[sev,setSev]=useState<string>("all");const[kevOnly,setKevOnly]=useState(false);const[fixOnly,setFixOnly]=useState(false);const[epssMin,setEpssMin]=useState(0);const[repoF,setRepoF]=useState("all");const[srcF,setSrcF]=useState("all");const[sortKey,setSortKey]=useState("epss");const[sortDir,setSortDir]=useState(-1);const[expanded,setExpanded]=useState<Set<string>>(new Set());const[pageN,setPageN]=useState(0);const PAGE=50;
  useEffect(()=>{setPageN(0);},[q,sev,kevOnly,fixOnly,epssMin,repoF,srcF]);
  const filtered=useMemo(()=>{
    const ql=q.trim().toLowerCase();const sr:Record<string,number>={critical:0,high:1,medium:2,low:3,negligible:4,unknown:5};
    let xs=aggs.filter(a=>{
      if(sev!=="all"&&a.sev!==sev)return false;
      if(kevOnly&&!a.kev)return false;
      if(fixOnly&&a.fixable===0)return false;
      if(a.epss<epssMin)return false;
      if(repoF!=="all"&&!a.repos.has(repoF))return false;if(srcF!=="all"&&!a.srcTypes.has(srcF))return false;
      if(ql){const hit=a.id.toLowerCase().includes(ql)||a.occ.some((o:any)=>(`${o.pkg} @${o.version} ${o.pkg}@${o.version} ${o.repoLabel}`).toLowerCase().includes(ql));if(!hit)return false;}
      return true;
    });
    xs.sort((a,b)=>{let r=0;if(sortKey==="cve")r=a.id.localeCompare(b.id);else if(sortKey==="sev")r=(sr[a.sev]-sr[b.sev])||(b.score-a.score);else if(sortKey==="epss")r=a.epss-b.epss;else r=a.repos.size-b.repos.size;return r*sortDir;});
    return xs;
  },[aggs,q,sev,kevOnly,fixOnly,epssMin,repoF,srcF,sortKey,sortDir]);
  const pages=Math.max(1,Math.ceil(filtered.length/PAGE));const cur=Math.min(pageN,pages-1);const rows=filtered.slice(cur*PAGE,cur*PAGE+PAGE);
  const toggle=(id:string)=>setExpanded(p=>{const n=new Set(p);n.has(id)?n.delete(id):n.add(id);return n;});
  const epssCol=(e:number)=>e>=0.5?"#ff4d6d":e>=0.1?"#ff8c42":"#4cc9f0";
  const thS:React.CSSProperties={fontSize:11,color:C.ts,fontWeight:500,textAlign:"left",padding:"9px 12px",letterSpacing:"0.04em",whiteSpace:"nowrap",borderBottom:`1px solid ${C.bd}`};
  const tdS:React.CSSProperties={padding:"11px 12px",fontSize:12.5,whiteSpace:"nowrap"};
  const selS:React.CSSProperties={fontSize:12,padding:"7px 9px",borderRadius:7,border:`1px solid ${C.bd2}`,background:C.surface,color:C.ts,cursor:"pointer"};
  const kevBadge:React.CSSProperties={fontSize:10,fontWeight:600,padding:"2px 6px",borderRadius:4,background:"rgba(251,146,60,0.15)",color:"#fdba74",border:"1px solid rgba(251,146,60,0.4)",marginRight:4};
  const enisaBadge:React.CSSProperties={fontSize:10,fontWeight:600,padding:"2px 6px",borderRadius:4,background:"rgba(167,139,250,0.15)",color:"#c4b5fd",border:"1px solid rgba(167,139,250,0.4)"};
  const pgBtn=(dis:boolean):React.CSSProperties=>({fontSize:13,padding:"4px 11px",borderRadius:7,border:`1px solid ${C.bd2}`,background:C.surface,color:dis?C.tt:C.ts,cursor:dis?"default":"pointer",opacity:dis?0.5:1});
  const chip=(label:any,active:boolean,onClick:()=>void,extra?:any)=><button onClick={onClick} style={{fontSize:12,padding:"6px 10px",borderRadius:7,border:`1px solid ${active?"rgba(91,157,255,0.4)":C.bd2}`,background:active?"rgba(91,157,255,0.14)":C.surface,color:active?C.acc:C.ts,cursor:"pointer",whiteSpace:"nowrap",...(extra||{})}}>{label}</button>;
  const sortHdr=(k:string,label:string,base?:string)=>{const active=sortKey===k;return <th onClick={()=>{if(active)setSortDir(d=>(-d) as any);else{setSortKey(k);setSortDir(k==="cve"?1:-1);}}} style={{...thS,cursor:"pointer",color:active?C.tp:(base||C.ts)}}>{label} <span style={{color:active?C.acc:C.tt}}>{active?(sortDir<0?"↓":"↑"):"↕"}</span></th>;};
  // Each line is vulnsCsvLine's (app/lib/feedStatus.ts, T2311): the page keeps the filter, the CI words and the download.
  const exportCsv=()=>{const lines:string[]=[];for(const a of filtered)for(const o of a.occ)lines.push(vulnsCsvLine(a,o,CI_CSV[o.ci as CiCtx]));const csv=[VULNS_CSV_HEADER.join(","),...lines].join("\n");const el=document.createElement("a");el.href="data:text/csv;charset=utf-8,"+encodeURIComponent(csv);el.download=`vulnerabilities-${new Date().toISOString().slice(0,10)}.csv`;el.click();};

  return(
    <div>
      <div style={{display:"flex",alignItems:"flex-start",justifyContent:"space-between",gap:12,flexWrap:"wrap",marginBottom:4}}>
        <div><div style={{fontSize:22,fontWeight:700,color:C.tp}}>Vulnerabilities</div><div style={{fontSize:12.5,color:C.ts,marginTop:4}}>Every finding across all repositories. Click a row to see each affected package and repo.</div></div>
        <button onClick={exportCsv} style={{fontSize:12,padding:"7px 12px",borderRadius:7,border:"1px solid rgba(91,157,255,0.35)",background:"rgba(91,157,255,0.1)",color:C.acc,cursor:"pointer",display:"inline-flex",alignItems:"center",gap:6}}><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>Export CSV</button>
      </div>
      <div style={{display:"grid",gridTemplateColumns:"repeat(4,1fr)",gap:10,margin:"14px 0"}}>
        {[["Findings",M.findings,C.tp],["Distinct vulns",M.distinctVulns,C.tp],["Exploited",exWait&&M.cves.size>0?null:M.exploited,C.kev],["EPSS ≥ 50%",M.highEpss,"#a78bfa"]].map(([l,v,c]:any)=><div key={l} style={{background:C.surface,borderRadius:8,padding:"10px 12px"}}><div style={{fontSize:11,color:C.tt}}>{l}</div>{/* null: waiting for CISA KEV and ENISA EUVD (R-108, T2214) */}<div data-testid={v===null&&!cov.none?"vulns-exploited-wait":undefined} style={{fontSize:20,fontWeight:600,color:cov.none||v===null?C.ts:c}} title={cov.none?cov.words:v===null?exWait:undefined}>{cov.none?"Not matched":v===null?"…":typeof v==="number"?v.toLocaleString():v}</div></div>)}
      </div>
      {(cov.none||cov.partial)&&<div data-testid="vulns-coverage" style={{fontSize:12,color:C.ts,margin:"-6px 0 12px"}}>{cov.none?cov.words:cov.partial}</div>}
      <div style={{display:"flex",flexWrap:"wrap",gap:8,alignItems:"center",marginBottom:12}}>
        <div style={{display:"flex",alignItems:"center",gap:7,background:C.surface,border:`1px solid ${C.bd2}`,borderRadius:8,padding:"7px 10px",flex:1,minWidth:180}}>
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke={C.tt} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="11" cy="11" r="8"/><path d="M21 21l-4.3-4.3"/></svg>
          <input value={q} onChange={e=>setQ(e.target.value)} placeholder="Search CVE, package, or repo…" style={{border:"none",outline:"none",background:"transparent",color:C.tp,fontSize:12.5,width:"100%"}}/>
        </div>
        {["all","critical","high","medium","low"].map(s=>chip(s==="all"?"All":s[0].toUpperCase()+s.slice(1),sev===s,()=>setSev(s),s!=="all"&&sev===s?{background:SEV_STYLE[s as SevKey].solid,color:SEV_STYLE[s as SevKey].solidText,borderColor:SEV_STYLE[s as SevKey].solid}:undefined))}
        {chip(<span style={{display:"inline-flex",alignItems:"center",gap:5}}><FlameIcon size={12} color={kevOnly?"#1a0a00":C.kev}/>KEV only</span>,kevOnly,()=>setKevOnly(v=>!v),kevOnly?{background:C.kev,color:"#1a0a00",borderColor:C.kev}:undefined)}
        {chip("Fix available",fixOnly,()=>setFixOnly(v=>!v))}
        <select value={epssMin} onChange={e=>setEpssMin(parseFloat(e.target.value))} style={selS}><option value="0">EPSS: any</option><option value="0.1">EPSS ≥ 0.1</option><option value="0.5">EPSS ≥ 0.5</option><option value="0.9">EPSS ≥ 0.9</option></select>
        <select value={repoF} onChange={e=>setRepoF(e.target.value)} style={selS}><option value="all">All repos</option>{scanNames.map(s=><option key={s} value={s}>{nameOf(metaByScan[s]?.source_url||s)}</option>)}</select><select value={srcF} onChange={e=>setSrcF(e.target.value)} style={selS}><option value="all">All sources</option><option value="repo">Repo</option><option value="manual">Manual</option><option value="upload">Upload</option></select>
      </div>
      <div style={{border:`1px solid ${C.bd}`,borderRadius:12,overflow:"hidden",background:C.surface}}>
        <div style={{overflowX:"auto"}}>
          <table style={{width:"100%",borderCollapse:"collapse",minWidth:760}}>
            <thead><tr style={{background:C.surface2}}>{sortHdr("cve","CVE")}{sortHdr("sev","Severity · CVSS")}{sortHdr("epss","EPSS",C.acc)}<th style={thS}>KEV</th><th style={thS}>Source</th>{sortHdr("repos","Found in")}<th style={thS}>Packages</th><th style={thS}>Fix</th><th style={thS}></th></tr></thead>
            <tbody>
              {rows.length===0&&<tr><td colSpan={9} style={{padding:"36px 0",textAlign:"center",color:C.ts,fontSize:13}}>{connected?(vulns.length===0&&vulnCoverage(metaByScan).words||"No vulnerabilities match the filters."):"Connecting to live data…"}</td></tr>}
              {rows.flatMap(a=>{const open=expanded.has(a.id);const sty=SEV_STYLE[a.sev as SevKey];const fixCell=a.occ.length>0&&a.fixable===a.occ.length?(new Set(a.occ.map((o:any)=>o.fix)).size===1?a.occ[0].fix:"all fixable"):a.fixable===0?"—":`${a.fixable}/${a.occ.length} fixable`;
                const els:any[]=[
                  <tr key={a.id} onClick={()=>toggle(a.id)} style={{cursor:"pointer",borderBottom:`1px solid ${C.bd}`,background:open?"rgba(91,157,255,0.06)":a.kev?"rgba(251,146,60,0.05)":"transparent"}}>
                    <td style={{...tdS,fontFamily:"monospace",fontWeight:500,color:open?"#93c5fd":C.tp}}>{a.cve}</td>
                    <td style={tdS}><span style={{background:sty.solid,color:sty.solidText,fontSize:10,fontWeight:600,padding:"2px 7px",borderRadius:4,letterSpacing:"0.03em"}}>{sty.label}{a.score?" · "+a.score.toFixed(1):""}</span></td>
                    <td style={{...tdS,fontFamily:"monospace",fontWeight:600,color:a.epss>0?epssCol(a.epss):C.tt}}>{a.epss>0?a.epss.toFixed(2):"—"}</td>
                    <td style={tdS}>{a.kev?<span>{a.cisa&&<span style={kevBadge}>CISA</span>}{a.enisa&&<span style={enisaBadge}>ENISA</span>}</span>:<span style={{color:C.tt}}>—</span>}</td><td style={tdS}><span style={{display:"inline-flex",gap:4,flexWrap:"wrap"}}>{[...a.srcTypes].map((s:string)=>{const sc=s==="upload"?{b:"rgba(52,211,153,0.12)",c:"#6ee7b7"}:s==="manual"?{b:"rgba(167,139,250,0.15)",c:"#c4b5fd"}:{b:"rgba(91,157,255,0.14)",c:C.acc};return<span key={s} style={{fontSize:10,padding:"2px 7px",borderRadius:4,background:sc.b,color:sc.c,fontWeight:500}}>{s}</span>;})}</span></td>
                    <td style={{...tdS,color:C.ts}}>{a.repos.size===1?a.occ[0].repoLabel:`${a.repos.size} sources`}</td>
                    <td style={{...tdS,color:C.ts}}>{a.occ.length===1?<span style={{fontFamily:"monospace"}}>{a.occ[0].pkg}{a.occ[0].version?" @"+a.occ[0].version:""}<CiTag ctx={a.occ[0].ci}/></span>:`${a.occ.length} packages`}</td>
                    <td style={{...tdS,fontFamily:"monospace",color:fixCell==="—"?C.tt:String(fixCell).includes("fixable")?C.ts:"#6ee7b7"}}>{fixCell}</td>
                    <td style={tdS}><span style={{color:open?"#93c5fd":C.tt,display:"inline-block",transform:open?"rotate(90deg)":"none",transition:"transform 0.15s"}}>›</span></td>
                  </tr>
                ];
                if(open){
                  const byRepo:Record<string,any[]>={};for(const o of a.occ){(byRepo[o.repo]=byRepo[o.repo]||[]).push(o);}
                  els.push(<tr key={a.id+"::x"}><td colSpan={9} style={{padding:0,background:"#0b1220",borderBottom:`1px solid ${C.bd}`,borderLeft:`3px solid ${C.acc}`}}>
                    {a.desc&&<div style={{padding:"10px 16px 4px",fontSize:12,color:C.ts,lineHeight:1.5}}>{a.desc}</div>}
                    <div style={{padding:"4px 12px 10px"}}>
                      {Object.keys(byRepo).map(rk=>{const list=byRepo[rk];return <div key={rk||"unknown"}>
                        <div style={{display:"flex",alignItems:"center",gap:8,padding:"10px 6px 6px",fontSize:11,color:C.ts}}><svg width="14" height="14" viewBox="0 0 24 24" fill={C.tt}><path d="M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61-.546-1.385-1.335-1.755-1.335-1.755-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23a11.5 11.5 0 0 1 6 0c2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12"/></svg>{list[0].repoLabel}<span style={{color:C.tt}}>· {list.length}</span></div>
                        {list.map((o:any,i:number)=><div key={i} style={{display:"grid",gridTemplateColumns:"1.4fr 2fr auto",gap:12,alignItems:"center",padding:"7px 12px",borderBottom:`1px solid rgba(148,163,184,0.07)`,fontSize:12}}>
                          <span style={{fontFamily:"monospace",color:C.tp,overflow:"hidden",textOverflow:"ellipsis"}}>{o.pkg}{o.version?<span style={{color:C.tt}}> @{o.version}</span>:""}</span>
                          <span style={{fontFamily:"monospace",color:C.tt,overflow:"hidden",textOverflow:"ellipsis"}} title={o.path}>{o.path||"—"}<CiTag ctx={o.ci}/></span>
                          <span style={{fontFamily:"monospace",color:o.fix?"#6ee7b7":C.tt,whiteSpace:"nowrap"}}>{o.fix?"→ "+o.fix:"no fix"}</span>
                        </div>)}
                      </div>;})}
                    </div>
                  </td></tr>);
                }
                return els;
              })}
            </tbody>
          </table>
        </div>
        <div style={{display:"flex",alignItems:"center",justifyContent:"space-between",padding:"12px 16px",borderTop:`1px solid ${C.bd}`}}>
          <span style={{fontSize:12,color:C.tt}}>Showing {filtered.length===0?0:cur*PAGE+1}–{Math.min((cur+1)*PAGE,filtered.length)} of {filtered.length.toLocaleString()} distinct vulns · {M.findings.toLocaleString()} findings</span>
          <div style={{display:"flex",gap:8,alignItems:"center"}}>
            <button onClick={()=>setPageN(p=>Math.max(0,p-1))} disabled={cur<=0} style={pgBtn(cur<=0)}>‹</button>
            <span style={{fontSize:12,color:C.ts}}>{cur+1} / {pages}</span>
            <button onClick={()=>setPageN(p=>Math.min(pages-1,p+1))} disabled={cur>=pages-1} style={pgBtn(cur>=pages-1)}>›</button>
          </div>
        </div>
      </div>
    </div>
  );
}

// ── Feeds (provenance + freshness) ────────────────────────────────
function FeedsPage({natsClient,vulns,kev7Lookup,enisaLookup,epssLookup}:{natsClient:any;vulns:VulnRow[];kev7Lookup:Record<string,Kev7Row>;enisaLookup:Record<string,EnisaRow>;epssLookup:Record<string,EpssRow>;}){
  const FEEDS=[
    {key:"epss",name:"EPSS",ts:EPSS_TS,source:"FIRST.org · epss.cyentia.com",cadence:"daily",staleH:36},
    {key:"kev",name:"CISA KEV",ts:KEV7_TS,source:"CISA",cadence:"as-published",staleH:720},
    {key:"enisa",name:"ENISA EUVD",ts:ENISA_TS,source:"ENISA · euvdservices.enisa.europa.eu",cadence:"weekly",staleH:192},
    {key:"vuln",name:"Grype findings",ts:GRYPE_DB_TS,source:"Grype · NVD + GHSA",cadence:"daily",staleH:GRYPE_DB_FRESH_H},
  ];
  const PLANNED=[
    {name:"OSV.dev",note:"PyPI · RustSec · Go vuln.go.dev ecosystems not in the Grype DB"},
    {name:"NVD (direct)",note:"CVSS + CPE straight from the NVD API"},
    {name:"GitHub GHSA (direct)",note:"advisory metadata pulled directly, not via Grype"},
    {name:"VulnCheck KEV",note:"broader exploited-in-wild catalog than CISA KEV"},
  ];
  const[counts,setCounts]=useState<Record<string,number|null>>({});
  const[fresh,setFresh]=useState<Record<string,number|null>>({});
  const[readErr,setReadErr]=useState<Record<string,string>>({});
  const[grype,setGrype]=useState<GrypeDb|null>(null); // the vulnerability database, as SBOM scans reports it (R-116)
  const[loading,setLoading]=useState(false);
  const[loadedAt,setLoadedAt]=useState<number|null>(null);
  const tsMs=(row:any):number|null=>{if(!row)return null;const v:any=row._system_ts;if(v==null||v==="")return null;if(typeof v==="number")return v<1e12?v*1000:v;const s=String(v).trim();if(/^\d+$/.test(s)){const n=Number(s);return n<1e12?n*1000:n;}const d=new Date(s.replace(" ","T"));return isNaN(d.getTime())?null:d.getTime();};
  const ago=(ms:number|null|undefined):string=>{if(ms==null)return"—";const s=Math.max(0,(Date.now()-ms)/1000);if(s<90)return"just now";const m=s/60;if(m<90)return`${Math.round(m)}m ago`;const h=m/60;if(h<48)return`${Math.round(h)}h ago`;return`${Math.round(h/24)}d ago`;};
  const load=async()=>{
    if(!natsClient?.queryData)return;setLoading(true);
    const nc:Record<string,number|null>={},nf:Record<string,number|null>={},ne:Record<string,string>={};
    const why=(e:any)=>String(e?.message??e??"no answer");
    let db:GrypeDb|null=null;
    for(const f of FEEDS){
      if(f.key==="vuln"){
        // One row per report; the newest says when the database was built and how many records it holds.
        try{const rr=await natsClient.queryData({tablespaceXUID:f.ts,queryType:"ast_rows",query:{filter:null,order_by:[{target:{field:"_system_ts"},direction:"DESC"}],limit:1}});const row=(rr?.rows||[])[0];db=grypeDbStatus(row?{text:row.status??row[GRYPE_DB_STATUS_TAG]}:null);}catch(e){db=null;ne[f.key]=why(e);}
        nc[f.key]=db?.rows??null;nf[f.key]=db?.built??null;continue;
      }
      try{const cr=await natsClient.queryData({tablespaceXUID:f.ts,queryType:"ast_count",query:{filter:null}});nc[f.key]=typeof cr?.count==="number"?cr.count:(Array.isArray(cr?.rows)?cr.rows.length:null);}catch(e){nc[f.key]=null;ne[f.key]=why(e);}
      try{const rr=await natsClient.queryData({tablespaceXUID:f.ts,queryType:"ast_rows",query:{filter:null,order_by:[{target:{field:"_system_ts"},direction:"DESC"}],limit:1}});nf[f.key]=tsMs((rr?.rows||[])[0]);}catch(e){nf[f.key]=null;ne[f.key]??=why(e);}
    }
    setCounts(nc);setFresh(nf);setReadErr(ne);setGrype(db);setLoadedAt(Date.now());setLoading(false);
  };
  useEffect(()=>{load();},[natsClient]);
  const cids=useMemo(()=>Array.from(exploitedCves(vulns,{},{}).cves),[vulns]); // the distinct CVEs behind the findings (cvesFrom, R-107, T2302), as the Dashboard counts
  const total=cids.length;
  const inScope=(key:string)=>{if(key==="vuln")return total;const lk:any=key==="epss"?epssLookup:key==="kev"?kev7Lookup:key==="enisa"?enisaLookup:{};return cids.filter(c=>lk[c]).length;};
  // A feed whose rows come without a write time (_system_ts) is read through the reference
  // organisation (platform REQ-005 D318 (10)): its rows are results only, so the page shows its row
  // count and coverage, and no source, cadence, last update or fresh/stale. An empty feed (a count
  // of 0 that was read) shows as before (D318 (14)), and "Grype findings" always has its times: it is the
  // edge's vulnerability database as SBOM scans reports it, not a shared feed (R-116). A feed whose
  // count or newest row could not be read reads "unavailable" with the reason (D318 (7)).
  const timed=(f:any)=>f.key==="vuln"||fresh[f.key]!=null||counts[f.key]===0;
  const stateOf=(f:any):"ok"|"stale"|"none"=>{const ms=fresh[f.key];if(ms==null)return"none";return (Date.now()-ms)/3600000<=f.staleH?"ok":"stale";};
  const DOT:Record<string,string>={ok:C.ok,stale:"#fbbf24",none:C.tt};
  return(
    <div>
      <div style={{display:"flex",alignItems:"flex-start",justifyContent:"space-between",gap:16,marginBottom:4,flexWrap:"wrap"}}>
        <div>
          <div style={{fontSize:22,fontWeight:700,color:C.tp,marginBottom:4}}>Threat Intel Feeds</div>
          <div style={{fontSize:13,color:C.ts,maxWidth:660}}>Provenance and freshness of every enrichment source behind Threat Intel. “Updated” is when datumcore last loaded the data; for Grype, when its vulnerability database was built. “Cadence” is how often the upstream source publishes.</div>
        </div>
        <button onClick={load} disabled={loading} style={{...btnSmall,background:"rgba(91,157,255,0.12)",color:C.acc,borderColor:"rgba(91,157,255,0.35)",display:"inline-flex",alignItems:"center",gap:6,whiteSpace:"nowrap",opacity:loading?0.6:1,cursor:loading?"default":"pointer"}}>
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" style={loading?{animation:"spin 0.8s linear infinite"}:undefined}><path d="M21 2v6h-6"/><path d="M3 12a9 9 0 0 1 15-6.7L21 8"/><path d="M3 22v-6h6"/><path d="M21 12a9 9 0 0 1-15 6.7L3 16"/></svg>
          {loading?"Reloading…":"Reload"}
        </button>
      </div>
      <div style={{fontSize:11,color:C.tt,marginBottom:18}}>{loadedAt?`Read from edge ${ago(loadedAt)} · `:""}re-reads the latest data already in datumcore — it does not re-poll the upstream source.</div>
      <div style={{border:`1px solid ${C.bd}`,borderRadius:12,overflow:"hidden",background:C.surface}}>
        <table style={{width:"100%",borderCollapse:"collapse",fontSize:13}}>
          <thead><tr style={{borderBottom:`1px solid ${C.bd}`,background:C.surface2}}>
            {["Feed","Updated","Rows","In scope","Coverage","Cadence","Source"].map(h=><th key={h} style={{textAlign:(h==="Rows"||h==="In scope"||h==="Coverage")?"right":"left",padding:"11px 14px",color:C.ts,fontWeight:500,fontSize:12,whiteSpace:"nowrap"}}>{h}</th>)}
          </tr></thead>
          <tbody>
            {FEEDS.map(f=>{const st=stateOf(f);const isc=counts[f.key];const sc=inScope(f.key);const cov=total>0?Math.round((sc/total)*100):null;return(
              <tr key={f.key} data-testid={`feed-row-${f.key}`} style={{borderBottom:`1px solid ${C.bd}`}}>
                <td style={{padding:"12px 14px",color:C.tp,fontWeight:500}}><span style={{display:"inline-flex",alignItems:"center",gap:8}}><span data-testid={`feed-dot-${f.key}`} data-state={st} style={{width:8,height:8,borderRadius:"50%",background:DOT[st],flexShrink:0,boxShadow:st==="ok"?`0 0 6px ${C.ok}`:"none"}}/>{f.name}</span></td>
                <td data-testid={`feed-updated-${f.key}`} style={{padding:"12px 14px",color:st==="stale"?"#fbbf24":C.ts,whiteSpace:f.key==="vuln"&&grype&&grype.built==null?"normal":"nowrap"}}>{readErr[f.key]?<span data-testid={`feed-read-error-${f.key}`} title={readErr[f.key]}>unavailable: {readErr[f.key]}</span>:f.key==="vuln"&&grype&&grype.built==null?<span data-testid="feed-grype-reason">{grype.reason}</span>:timed(f)?<span title={fresh[f.key]!=null?new Date(fresh[f.key]!).toLocaleString():undefined}>{ago(fresh[f.key])}</span>:""}{st==="stale"&&<span style={{fontSize:10,marginLeft:6,color:"#fbbf24",fontWeight:600}}>STALE</span>}</td>
                <td data-testid={`feed-rows-${f.key}`} title={f.key==="vuln"&&isc==null&&grype?.reason?grype.reason:undefined} style={{padding:"12px 14px",textAlign:"right",fontFamily:"monospace",color:C.tp,fontVariantNumeric:"tabular-nums"}}>{isc==null?"—":isc.toLocaleString()}</td>
                <td style={{padding:"12px 14px",textAlign:"right",fontFamily:"monospace",color:C.ts,fontVariantNumeric:"tabular-nums"}}>{sc.toLocaleString()}</td>
                <td style={{padding:"12px 14px",textAlign:"right",fontFamily:"monospace",color:cov!=null&&cov>=50?C.ok:C.ts,fontVariantNumeric:"tabular-nums"}}>{cov==null?"—":cov+"%"}</td>
                <td style={{padding:"12px 14px",color:C.ts,whiteSpace:"nowrap"}}>{timed(f)?f.cadence:""}</td>
                <td style={{padding:"12px 14px",color:C.tt,fontSize:12}}>{timed(f)?f.source:""}</td>
              </tr>);})}
            {PLANNED.map(p=>(
              <tr key={p.name} style={{borderBottom:`1px solid ${C.bd}`,opacity:0.5}}>
                <td style={{padding:"12px 14px",color:C.ts}}><span style={{display:"inline-flex",alignItems:"center",gap:8}}><span style={{width:8,height:8,borderRadius:"50%",background:"transparent",border:`1px dashed ${C.tt}`,flexShrink:0}}/>{p.name}</span></td>
                <td colSpan={5} style={{padding:"12px 14px",color:C.tt,fontSize:12}}>{p.note}</td>
                <td style={{padding:"12px 14px",color:C.tt,fontSize:11,textAlign:"right",whiteSpace:"nowrap"}}>planned</td>
              </tr>))}
          </tbody>
        </table>
      </div>
      <div style={{marginTop:14,padding:"12px 14px",border:`1px solid ${C.bd}`,borderRadius:10,background:C.surface2,fontSize:12,color:C.ts,lineHeight:1.55}}>
        <span style={{color:C.tp,fontWeight:600}}>Coverage note. </span>“In scope” counts the CVE/GHSA identifiers in your scanned findings that each feed enriches; coverage is that share of all {total.toLocaleString()} distinct findings. Blind spots: findings carrying only a GHSA id with no mapped CVE never match EPSS or CISA KEV, and ecosystems outside the Grype DB (some PyPI/RustSec/Go advisories) aren’t ingested — those are what the planned OSV.dev / GHSA-direct sources would close.
      </div>
      <div style={{marginTop:10,fontSize:11,color:C.tt,lineHeight:1.55}}>
        <span style={{color:C.ts,fontWeight:600}}>About Reload &amp; re-ingest. </span>The three intel feeds are pulled server-side on their own schedule (EPSS daily, CISA KEV as-published, ENISA weekly). Reload re-reads what has already been ingested — a page button can’t force the upstream re-pull. A true “re-ingest now” trigger and a per-load sync history are the next step; both need a small hook on the ingest side.
      </div>
    </div>
  );
}

// ── SBOM export (CycloneDX / SPDX) ───────────────────────────────
function purlOf(p:PkgRow):string{
  const eco:Record<string,string>={npm:"npm",python:"pypi",pip:"pypi","python-pip":"pypi",gem:"gem","ruby-gem":"gem","go-module":"golang",go:"golang","java-archive":"maven",maven:"maven","rust-crate":"cargo",cargo:"cargo",composer:"composer","php-composer":"composer",nuget:"nuget","dotnet":"nuget",deb:"deb","debian":"deb",rpm:"rpm",apk:"apk","github-action":"github","github-action-workflow":"github"};
  const t=(p.type||"").toLowerCase();const e=eco[t]||"generic";
  const name=(p.name||"").trim();const ver=(p.version||"").trim();
  // A git submodule (the platform's SCAN-38) is named by its address without https://; its version is
  // its release tag, or the commit when it has none: pkg:github/<owner>/<repo>@<version> on GitHub,
  // else pkg:generic/<repo>@<version>.
  if(t==="git-submodule"){const g=/^github\.com\/([^/]+)\/([^/]+)$/.exec(name);const v=ver?"@"+encodeURIComponent(ver):"";if(g)return `pkg:github/${encodeURIComponent(g[1])}/${encodeURIComponent(g[2])}${v}`;return `pkg:generic/${encodeURIComponent(name.split("/").pop()||name)}${v}`;}
  return `pkg:${e}/${encodeURIComponent(name).replace(/%40/g,"@").replace(/%2F/g,"/")}${ver?"@"+encodeURIComponent(ver):""}`;
}
function uuid4():string{return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g,c=>{const r=Math.random()*16|0;return (c==="x"?r:(r&0x3|0x8)).toString(16);});}
// SBOM tool version (R-210): raised by hand when the app is released.
const TOOL_VERSION="1.0.0";
// sbom exports (R-210): one row per repository with its fixed serial and the number of its last export.
const SBOM_EXPORTS_TS="tde5cf06b9a06513586b544d7cfab3399";
type ExportInfo={serial:string;version:number;phase:""|"pre-build"|"post-build"};
// A repository is scanned from source (before build); an image after build. The SBOM connector
// writes the metadata url_type "github" or "docker" as Syft did (the address says "repository"/"image"); both are read.
const phaseOf=(urlType?:string):ExportInfo["phase"]=>urlType==="repository"||urlType==="github"?"pre-build":urlType==="image"||urlType==="docker"?"post-build":"";
const PHASE_WORDS:Record<string,string>={"pre-build":"before build (scanned from source code)","post-build":"after build (scanned from a container image)"};
function dlJson(obj:any,filename:string){const s=JSON.stringify(obj,null,2);const a=document.createElement("a");a.href="data:application/json;charset=utf-8,"+encodeURIComponent(s);a.download=filename;a.click();}
// Licences in CycloneDX. Syft stores a package's licences as a JSON list ('["MIT"]'). Each one on
// this list of common SPDX ids is written as `id`; otherwise every licence is written as `name`,
// because the schema refuses an `id` that is not on the SPDX list.
const SPDX_IDS=new Set(["MIT","ISC","Apache-2.0","BSD-2-Clause","BSD-3-Clause","0BSD","GPL-2.0-only","GPL-2.0-or-later","GPL-3.0-only","GPL-3.0-or-later","LGPL-2.1-only","LGPL-2.1-or-later","LGPL-3.0-only","LGPL-3.0-or-later","AGPL-3.0-only","AGPL-3.0-or-later","MPL-2.0","EPL-2.0","Unlicense","CC0-1.0","CC-BY-4.0","Python-2.0","Zlib","BlueOak-1.0.0","Artistic-2.0","BSL-1.0","WTFPL"]);
function cdxLicenses(raw?:string):any[]|undefined{
  const s=(raw||"").trim();if(!s)return undefined;
  let list:string[];try{const j=JSON.parse(s);list=Array.isArray(j)?j.map(String):[String(j)];}catch{list=[s];}
  list=[...new Set(list.map(x=>x.trim()).filter(Boolean))];if(!list.length)return undefined;
  return list.every(x=>SPDX_IDS.has(x))?list.map(id=>({license:{id}})):list.map(name=>({license:{name}}));
}
// A package added by hand on the Packages tab (not found by Syft).
const isManual=(p:PkgRow)=>(p.pkg_id||"").startsWith("manual:");
// "owner" and "repo" of the first GitHub address in a text (a repository URL or a manual row's location).
function ghOwnerRepo(s?:string):[string,string]|null{const m=/github\.com\/([^/\s)]+)\/([^/\s)@]+)/.exec(s||"");return m?[m[1],m[2].replace(/\.git$/,"")]:null;}
const ghSupplier=(owner:string)=>({name:owner,url:["https://github.com/"+owner]});
// Who supplies a component (CycloneDX `supplier`, SPDX `supplier`): a GitHub Action's owner, the GitHub owner
// in a manual row's location, a Go module's owner from its path, or the author an npm, PyPI or crates.io
// registry names for that version (registryAuthors).
type Supplier={name:string;url?:string[]};
const ECO_OF:Record<string,string>={npm:"npm",python:"pypi",pip:"pypi","python-pip":"pypi","rust-crate":"cargo",cargo:"cargo"};
const regKey=(eco:string,p:PkgRow)=>eco+"|"+(p.name||"")+"@"+(p.version||"");
// A Go module's owner, read from its path: the account on a code host, or the project a vanity path belongs to.
function goSupplier(name:string):Supplier|undefined{
  const n=name.trim();let m:RegExpExecArray|null;
  if(n==="stdlib"||/^golang\.org\/x\//.test(n))return{name:"The Go Authors",url:["https://go.dev"]};
  if((m=/^(github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)\/([^/]+)\//.exec(n)))return{name:m[2],url:[`https://${m[1]}/${m[2]}`]};
  if((m=/^gopkg\.in\/([^/.]+)\/[^/]+$/.exec(n)))return ghSupplier(m[1]);
  if((m=/^gopkg\.in\/([^/.]+)\.v\d+$/.exec(n)))return ghSupplier("go-"+m[1]);
  if(/^(google\.golang\.org|cloud\.google\.com)\//.test(n))return{name:"Google",url:["https://"+n.split("/")[0]]};
  if(/^(k8s\.io|sigs\.k8s\.io)\//.test(n))return{name:"The Kubernetes Authors",url:["https://kubernetes.io"]};
  if(/^go\.uber\.org\//.test(n))return{name:"Uber",url:["https://go.uber.org"]};
  if(/^go\.opentelemetry\.io\//.test(n))return{name:"OpenTelemetry",url:["https://opentelemetry.io"]};
  return undefined;
}
function supplierOf(p:PkgRow,reg:Record<string,Supplier>):Supplier|undefined{
  const t=(p.type||"").toLowerCase();
  if(t==="github-action"||t==="github-action-workflow"){const o=(p.name||"").split("/")[0];return o?ghSupplier(o):undefined;}
  if(isManual(p)){const g=ghOwnerRepo(p.location);return g?ghSupplier(g[0]):undefined;}
  if(t==="go-module"||t==="go")return goSupplier(p.name||"");
  // A git submodule's name is its address (github.com/<owner>/<repo>), read as a Go module path is.
  // A copied library folder has no supplier the platform can know.
  if(t==="git-submodule")return goSupplier(p.name||"");
  const eco=ECO_OF[t];return eco?reg[regKey(eco,p)]:undefined;
}
// The supplier of every component of an export, with one rule more than supplierOf: an npm package the
// registry does not know that nothing depends on is the repository's own project (its package-lock root),
// so its supplier is the repository's owner. isChild says whether something depends on the package.
function suppliersFor(url:string,pkgList:PkgRow[],reg:Record<string,Supplier>,isChild:(p:PkgRow)=>boolean):Map<PkgRow,Supplier>{
  const owner=ghOwnerRepo(url);const out=new Map<PkgRow,Supplier>();
  for(const p of pkgList){const s=supplierOf(p,reg)||((p.type||"").toLowerCase()==="npm"&&owner&&!isChild(p)?ghSupplier(owner[0]):undefined);if(s)out.set(p,s);}
  return out;
}
// A person's or company's name as a registry writes it, without an e-mail address or a web address after it.
const plainName=(s:any)=>String(s||"").split(/[,\n]/)[0].replace(/\s*[(<].*$/,"").trim();
// Authors for an export, from the public npm, PyPI and crates.io registries: one call per package version,
// 8 at a time, 5 s each. A package a registry does not answer for gets no supplier; the export still goes ahead.
async function registryAuthors(pkgs:PkgRow[]):Promise<Record<string,Supplier>>{
  const want=new Map<string,[string,string,string]>();
  for(const p of pkgs){const eco=ECO_OF[(p.type||"").toLowerCase()];if(eco&&p.name&&p.version&&!isManual(p))want.set(regKey(eco,p),[eco,p.name,p.version]);}
  const keys=[...want.keys()];const out:Record<string,Supplier>={};let next=0;
  const ask=async(u:string)=>{const ctl=new AbortController();const timer=setTimeout(()=>ctl.abort(),5000);
    try{const r=await fetch(u,{signal:ctl.signal});return r.ok?await r.json():null;}catch{return null;}finally{clearTimeout(timer);}};
  const one=async(k:string)=>{
    const [eco,n,v]=want.get(k)!;let s:Supplier|undefined;
    if(eco==="npm"){const j=await ask(`https://registry.npmjs.org/${n.replace("/","%2F")}/${encodeURIComponent(v)}`);if(j){
      let a:any=j.author;a=a&&typeof a==="object"?a.name:a;if(!a&&Array.isArray(j.maintainers)&&j.maintainers[0])a=j.maintainers[0].name;
      if(plainName(a))s={name:plainName(a)};}}
    else if(eco==="pypi"){const j=await ask(`https://pypi.org/pypi/${encodeURIComponent(n)}/${encodeURIComponent(v)}/json`);const i=j?.info;if(i){
      // author, else maintainer, else the name in "Name <address>" of the author's or maintainer's e-mail field.
      const fromMail=(m:any)=>{const x=/^\s*"?([^"<@,]+?)"?\s*</.exec(String(m||""));return x?x[1]:"";};
      const a=plainName(i.author)||plainName(i.maintainer)||plainName(fromMail(i.author_email))||plainName(fromMail(i.maintainer_email));
      if(a)s={name:a};}}
    else if(eco==="cargo"){const j=await ask(`https://crates.io/api/v1/crates/${encodeURIComponent(n)}/${encodeURIComponent(v)}`);const by=j?.version?.published_by;if(by){
      const a=plainName(by.name)||plainName(by.login);if(a)s={name:a,...(by.url?{url:[String(by.url)]}:{})};}}
    if(s)out[k]=s;
  };
  await Promise.all(Array.from({length:8},async()=>{while(next<keys.length)await one(keys[next++]);}));
  return out;
}
function buildCycloneDX(url:string,pkgList:PkgRow[],relList:RelRow[],vulnList:VulnRow[],pkgById:Record<string,PkgRow>,kev7Lookup:Record<string,Kev7Row>,enisaLookup:Record<string,EnisaRow>,epssLookup:Record<string,EpssRow>,label:string,info:ExportInfo,reg:Record<string,Supplier>={}){
  const ref=(p:PkgRow)=>p.pkg_id||purlOf(p);
  const owner=ghOwnerRepo(url);
  const depMap:Record<string,Set<string>>={};
  for(const r of relList){if(!r.from_pkg_id||!r.to_pkg_id)continue;const parent=pkgById[r.to_pkg_id],child=pkgById[r.from_pkg_id];if(!parent||!child)continue;(depMap[ref(parent)]=depMap[ref(parent)]||new Set()).add(ref(child));}
  const childRefs=new Set(Object.values(depMap).flatMap(s=>[...s]));
  const sups=suppliersFor(url,pkgList,reg,p=>childRefs.has(ref(p)));
  const components=pkgList.map(p=>{
    const man=isManual(p);const lic=cdxLicenses(p.licenses);const gh=man?ghOwnerRepo(p.location):null;
    const sup=sups.get(p);
    // A manual row is labelled as manual, never as something Syft found.
    const props=man?[{name:"vulnmgt:source",value:"manual"},...(p.type?[{name:"vulnmgt:package:type",value:p.type}]:[]),...(p.location?[{name:"vulnmgt:location",value:p.location}]:[])]
      :p.type?[{name:"syft:package:type",value:p.type},...(p.location?[{name:"syft:location",value:p.location}]:[]),...ciProps(p)]:[];
    return{type:"library",...(sup?{supplier:sup}:{}),name:p.name||"",...(p.version?{version:p.version}:{}),"bom-ref":ref(p),purl:purlOf(p),...(lic?{licenses:lic}:{}),...(ciContext(p)==="ci-nested"?{scope:"excluded"}:{}),...(gh?{externalReferences:[{type:"vcs",url:`https://github.com/${gh[0]}/${gh[1]}`}]}:{}),...(props.length?{properties:props}:{})};
  });
  // The product's direct parts: every component nothing else depends on, except CI actions that do
  // not run in this repository (scope "excluded").
  const top=components.filter(c=>!childRefs.has(c["bom-ref"])&&c.scope!=="excluded").map(c=>c["bom-ref"]);
  const dependencies=[...(top.length?[{ref:"root:"+label,dependsOn:top}]:[]),...Object.keys(depMap).map(k=>({ref:k,dependsOn:[...depMap[k]]}))];
  const vulnerabilities=vulnList.map(v=>{const id=(v.cve||v.vulnerability_id||"").toUpperCase();const k7=kev7Lookup[id],en=enisaLookup[id],ep=epssLookup[id];const p=pkgById[v.pkg_id||""];const ratings:any[]=[];const sc=parseFloat(v.score||"");const sv=(v.severity||"").toLowerCase();const sevOk=["critical","high","medium","low","info","none","unknown"].includes(sv);if(isFinite(sc)&&sc>0)ratings.push({score:sc,severity:sevOk?sv:undefined,method:"CVSSv31"});else if(sevOk)ratings.push({severity:sv,method:"other"});const properties:any[]=[];const epv=ep?.epss_score||en?.epss;if(epv)properties.push({name:"epss:score",value:String(epv)});if(ep?.percentile)properties.push({name:"epss:percentile",value:String(ep.percentile)});if(k7){properties.push({name:"cisa:kev",value:"true"});if(k7.due_date)properties.push({name:"cisa:due_date",value:String(k7.due_date)});}if(en)properties.push({name:"enisa:kev",value:"true"});properties.push(...ciProps(p));return{id:v.cve||v.vulnerability_id||"",source:{name:v.cve?"NVD":"GitHub Advisory"},...(ratings.length?{ratings}:{}),...(v.description?{description:v.description}:{}),...(v.fixed_version?{recommendation:`Upgrade to ${v.fixed_version}`}:{}),...(properties.length?{properties}:{}),...(p?{affects:[{ref:ref(p)}]}:{})};}).filter(x=>x.id);
  return {bomFormat:"CycloneDX",specVersion:"1.5",version:info.version,serialNumber:info.serial,metadata:{timestamp:new Date().toISOString(),...(info.phase?{lifecycles:[{phase:info.phase}]}:{}),tools:[{vendor:"LSEC",name:"VulnMgt",version:TOOL_VERSION}],authors:[{name:"LSEC"}],...(owner?{supplier:ghSupplier(owner[0])}:{}),component:{type:"application",name:label,"bom-ref":"root:"+label,...(url?{externalReferences:[{type:"vcs",url}]}:{})}},components,dependencies,vulnerabilities};
}
// CycloneDX 1.6 (R-209, SbomExport). "sbom" is the 1.5 document as 1.6; "sbom+ai" adds each AI model's
// ai_bom (its metadata.component as a machine-learning-model, its dataset components and its dependencies),
// skipping a bom-ref already present; "ai" is the same without packages and vulnerabilities.
type Cdx16Mode="sbom"|"sbom+ai"|"ai";
async function buildCycloneDX16(mode:Cdx16Mode,url:string,pkgList:PkgRow[],relList:RelRow[],vulnList:VulnRow[],pkgById:Record<string,PkgRow>,kev7Lookup:Record<string,Kev7Row>,enisaLookup:Record<string,EnisaRow>,epssLookup:Record<string,EpssRow>,label:string,models:AiModel[],info:ExportInfo){
  const ai=mode==="ai";
  const reg=ai?{}:await registryAuthors(pkgList);
  const doc:any={...buildCycloneDX(url,ai?[]:pkgList,ai?[]:relList,ai?[]:vulnList,pkgById,kev7Lookup,enisaLookup,epssLookup,label,info,reg),specVersion:"1.6"};
  // The manufacturer (new in 1.6) is the repository's owner, like the supplier.
  if(doc.metadata.supplier)doc.metadata.manufacturer=doc.metadata.supplier;
  if(ai)delete doc.vulnerabilities;
  if(mode==="sbom")return doc;
  const refs=new Set<string>(doc.components.map((c:any)=>c["bom-ref"]).filter(Boolean));const depRefs=new Set<string>(doc.dependencies.map((d:any)=>d.ref));
  const addComp=(c:any)=>{const r=c?.["bom-ref"];if(!c||(r&&refs.has(r)))return;if(r)refs.add(r);doc.components.push(c);};
  for(const m of models){
    const bom=m.ai_bom;const mc=bom?.metadata?.component;
    // A model without an ai_bom is described from its own row.
    addComp(mc?{...mc,type:"machine-learning-model"}:{type:"machine-learning-model",name:m.name||m.model_id,...(m.revision?{version:m.revision}:{}),"bom-ref":"model:"+(m.model_id||m.name),...(m.licence?{licenses:[{license:{name:m.licence}}]}:{})});
    for(const c of (Array.isArray(bom?.components)?bom.components:[]))addComp(c);
    for(const d of (Array.isArray(bom?.dependencies)?bom.dependencies:[]))if(d?.ref&&!depRefs.has(d.ref)){depRefs.add(d.ref);doc.dependencies.push(d);}
  }
  return doc;
}
const CDX16_FILE:Record<Cdx16Mode,string>={"sbom":"cyclonedx-1.6","sbom+ai":"sbom-aibom","ai":"aibom"};
async function buildSPDX(url:string,pkgList:PkgRow[],relList:RelRow[],vulnList:VulnRow[],pkgById:Record<string,PkgRow>,label:string,info:ExportInfo){
  // SPDX `supplier` names an organisation the way CycloneDX's supplier does, or says NOASSERTION.
  const reg=await registryAuthors(pkgList);
  const children=new Set(relList.filter(r=>r.to_pkg_id&&pkgById[r.to_pkg_id]&&r.from_pkg_id).map(r=>r.from_pkg_id as string));
  const sups=suppliersFor(url,pkgList,reg,p=>!!p.pkg_id&&children.has(p.pkg_id));
  const supplierText=(p:PkgRow)=>{const x=sups.get(p);return x?"Organization: "+x.name.replace(/[()]/g,""):"NOASSERTION";};
  const now=new Date().toISOString().replace(/\.\d{3}Z$/,"Z");const idOf=new Map<string,string>();pkgList.forEach((p,i)=>idOf.set(p.pkg_id||purlOf(p),`SPDXRef-Package-${i}`));
  const ref=(p:PkgRow)=>idOf.get(p.pkg_id||purlOf(p))||"SPDXRef-DOCUMENT";
  const lic=(raw?:string):string=>{const s=(raw||"").replace(/[\[\]"']/g,"").trim();return /^[0-9A-Za-z.\-+()\s]+$/.test(s)&&s?s:"NOASSERTION";};
  const vulnByPkg:Record<string,string[]>={};for(const v of vulnList){if(!v.pkg_id)continue;const id=(v.cve||v.vulnerability_id||"").toUpperCase();if(id)(vulnByPkg[v.pkg_id]=vulnByPkg[v.pkg_id]||[]).push(id);}
  const ciWhere=(p:PkgRow)=>p.location||"an unknown workflow file";
  const packages=pkgList.map(p=>{const cves=vulnByPkg[p.pkg_id||""]||[];const ci=ciContext(p);const ciNote=ci?` (in CI workflow ${ciWhere(p)})`:"";return {name:p.name||"",SPDXID:ref(p),versionInfo:p.version||"NOASSERTION",supplier:supplierText(p),downloadLocation:"NOASSERTION",filesAnalyzed:false,licenseConcluded:lic(p.licenses),licenseDeclared:lic(p.licenses),externalRefs:[{referenceCategory:"PACKAGE-MANAGER",referenceType:"purl",referenceLocator:purlOf(p)}],...(ci?{comment:`Used in CI workflow ${ciWhere(p)}${ci==="ci-nested"?"; does not run in this repository":""}`}:{}),...(cves.length?{annotations:cves.map(c=>({annotationType:"OTHER",annotator:"Tool: VulnMgt-"+TOOL_VERSION,annotationDate:now,comment:"vulnerability: "+c+ciNote}))}:{})};});
  // The repository itself: what the document DESCRIBES, and what CI actions are a build tool of.
  const ROOT="SPDXRef-Root";
  const own=ghOwnerRepo(url);
  packages.unshift({name:label,SPDXID:ROOT,versionInfo:"NOASSERTION",supplier:own?"Organization: "+own[0]:"NOASSERTION",downloadLocation:url||"NOASSERTION",filesAnalyzed:false,licenseConcluded:"NOASSERTION",licenseDeclared:"NOASSERTION",externalRefs:[]} as any);
  const relationships:any[]=[{spdxElementId:"SPDXRef-DOCUMENT",relationshipType:"DESCRIBES",relatedSpdxElement:ROOT}];
  for(const p of pkgList)if(ciContext(p))relationships.push({spdxElementId:ref(p),relationshipType:"BUILD_TOOL_OF",relatedSpdxElement:ROOT});
  for(const r of relList){if(!r.from_pkg_id||!r.to_pkg_id)continue;const parent=pkgById[r.to_pkg_id],child=pkgById[r.from_pkg_id];if(!parent||!child)continue;relationships.push({spdxElementId:ref(parent),relationshipType:"DEPENDS_ON",relatedSpdxElement:ref(child)});}
  return {spdxVersion:"SPDX-2.3",dataLicense:"CC0-1.0",SPDXID:"SPDXRef-DOCUMENT",name:label,documentNamespace:`https://spdx.org/spdxdocs/vulnmgt-${encodeURIComponent(label)}-${uuid4()}`,creationInfo:{created:now,creators:["Tool: VulnMgt-"+TOOL_VERSION,"Organization: LSEC"],comment:"SBOM version: "+info.version+(info.phase?". Generation context: "+PHASE_WORDS[info.phase]:"")},...(url?{comment:"source: "+url}:{}),packages,relationships};
}

function ExportPage({vulns,pkgs,rels,metaByScan,scanNames,connected,kev7Lookup,enisaLookup,epssLookup,analysers,natsClient}:{vulns:VulnRow[];pkgs:PkgRow[];rels:RelRow[];metaByScan:Record<string,MetaRow>;scanNames:string[];connected:boolean;kev7Lookup:Record<string,Kev7Row>;enisaLookup:Record<string,EnisaRow>;epssLookup:Record<string,EpssRow>;analysers:AnalyserData;natsClient:any;}){
  const [cdx16,setCdx16]=useState<Record<string,Cdx16Mode>>({});const [exErr,setExErr]=useState<Record<string,string>>({});const [exBusy,setExBusy]=useState("");
  // Each export of a repository, in any format, takes the next SBOM version and keeps its serial (R-210).
  // The row is read fresh each time; two people exporting at the same moment may get the same number.
  const recordExport=async(scan:string):Promise<ExportInfo>=>{
    if(!SBOM_EXPORTS_TS)throw new Error("the sbom exports TableSpace is not set up");
    // Only this repository's row, by its primary key (T1945: no longer the first 20000 rows of all).
    const old:any=await readRowByKey(natsClient,SBOM_EXPORTS_TS,"source_url",scan);
    const version=old?(Number(old.version)||0)+1:1;const serial=(old&&String(old.serial||""))||"urn:uuid:"+uuid4();
    const row={source_url:scan,serial,version,exported_at:new Date().toISOString().replace(/\.\d{3}Z$/,"Z")};
    const w:any=await (old?natsClient.editRecord({tablespaceXUID:SBOM_EXPORTS_TS,row}):natsClient.createRecord({tablespaceXUID:SBOM_EXPORTS_TS,row}));
    if(w?.status==="error")throw new Error(w.message||"the write was refused");
    return {serial,version,phase:phaseOf(metaByScan[scan]?.url_type)};
  };
  // Nothing downloads when the version could not be recorded.
  const doExport=async(scan:string,build:(info:ExportInfo)=>any,file:string)=>{if(exBusy)return;setExBusy(scan);setExErr(m=>({...m,[scan]:""}));try{const info=await recordExport(scan);dlJson(await build(info),file);}catch(e:any){setExErr(m=>({...m,[scan]:"Could not record the SBOM version: "+(e?.message||String(e))}));}finally{setExBusy("");}};
  const pkgById=useMemo(()=>{const m:Record<string,PkgRow>={};for(const p of pkgs)if(p.pkg_id)m[p.pkg_id]=p;return m;},[pkgs]);
  const pkgIdToScan=useMemo(()=>{const m:Record<string,string>={};for(const p of pkgs)if(p.pkg_id&&p.source_url)m[p.pkg_id]=p.source_url;return m;},[pkgs]);
  const repos=useMemo(()=>scanNames.map(scan=>{
    const meta=metaByScan[scan];
    const myPkgs=pkgs.filter(p=>(p.source_url||"")===scan);
    const myVulns=vulns.filter(v=>((v.source_url||pkgIdToScan[v.pkg_id||""]||""))===scan);
    const myRels=rels.filter(r=>(r.source_url||"")===scan);
    const expP=Number(meta?.total_packages||0),expV=Number(meta?.total_vulns||0);
    const nm=notMatchedWords(meta?.vuln_status);const done=!!meta&&expP>0&&myPkgs.length>=expP&&myVulns.length>=expV;
    return {nm,scan,url:meta?.source_url||scan,label:repoName(meta?.source_url||scan)||scan,pkgs:myPkgs,vulns:myVulns,rels:myRels,models:analysers.models.filter(m=>m.scan===scan||m.source_url===scan),done};
  }),[scanNames,pkgs,vulns,rels,metaByScan,pkgIdToScan,analysers]);
  const doneRepos=repos.filter(r=>r.done);const pending=repos.filter(r=>!r.done);
  const gh=<svg width="18" height="18" viewBox="0 0 24 24" fill={C.tt} style={{flexShrink:0}}><path d="M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61-.546-1.385-1.335-1.755-1.335-1.755-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23a11.5 11.5 0 0 1 6 0c2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12"/></svg>;
  const dico=<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>;
  const btn=(label:string,green:boolean,onClick:()=>void)=><button onClick={onClick} style={{fontSize:12,fontWeight:500,padding:"7px 11px",borderRadius:7,cursor:"pointer",display:"inline-flex",alignItems:"center",gap:6,whiteSpace:"nowrap",border:`1px solid ${green?"rgba(52,211,153,0.35)":"rgba(91,157,255,0.35)"}`,background:green?"rgba(52,211,153,0.1)":"rgba(91,157,255,0.1)",color:green?"#6ee7b7":"#7fb0ff"}}>{dico}{label}</button>;
  return(
    <div>
      <div style={{fontSize:22,fontWeight:700,color:C.tp}}>Export SBOM</div>
      <div style={{fontSize:12.5,color:C.ts,margin:"4px 0 18px",maxWidth:680}}>Download an enriched SBOM per repository. Only fully-scanned repos are listed — a scan in progress can’t be exported until it completes. CycloneDX carries the vulnerability + EPSS/KEV data natively; SPDX carries components, licenses, and dependencies (vulnerabilities as annotations).</div>
      <div style={{border:`1px solid ${C.bd}`,borderRadius:12,overflow:"hidden",background:C.surface}}>
        {doneRepos.length===0&&pending.length===0&&<div style={{padding:"36px 0",textAlign:"center",color:C.ts,fontSize:13}}>{connected?"No repositories yet. Add one from Add Repo, then Run Scan on Sources.":"Connecting to live data…"}</div>}
        {doneRepos.map(r=><div key={r.scan} style={{display:"flex",alignItems:"center",gap:16,padding:"16px 18px",borderBottom:`1px solid ${C.bd}`}}>
          {gh}
          <div style={{flex:1,minWidth:0}}>
            <div style={{fontSize:13.5,fontWeight:500,color:C.tp,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}}>{shortUrl(r.url)}</div>
            <div style={{fontSize:11.5,color:C.tt,marginTop:2}}>{r.pkgs.length.toLocaleString()} packages · {r.nm?<span title={r.nm}>vulnerabilities not matched: the file carries no vulnerabilities</span>:`${r.vulns.length.toLocaleString()} findings`}</div>
            {exErr[r.scan]&&<div role="alert" style={{fontSize:11.5,color:C.dng,marginTop:4}}>{exErr[r.scan]}</div>}
          </div>
          {r.nm?<span title={r.nm} style={{fontSize:10,fontWeight:600,color:C.ts,background:"rgba(148,163,184,0.1)",border:`1px solid ${C.bd2}`,borderRadius:5,padding:"2px 8px",whiteSpace:"nowrap"}}>NOT MATCHED</span>:<span style={{fontSize:10,fontWeight:600,color:"#6ee7b7",background:"rgba(52,211,153,0.12)",border:"1px solid rgba(52,211,153,0.3)",borderRadius:5,padding:"2px 8px",whiteSpace:"nowrap"}}>COMPLETE</span>}
          {btn("SPDX",true,()=>doExport(r.scan,info=>buildSPDX(r.url,r.pkgs,r.rels,r.vulns,pkgById,r.label,info),`${r.label}-spdx.json`))}
          {(()=>{const noAi=r.models.length===0;const md:Cdx16Mode=noAi?"sbom":(cdx16[r.scan]||"sbom");const why=" — No AI models found in this repository";return(<span style={{display:"inline-flex",gap:6,alignItems:"center"}}>
            <select value={md} onChange={e=>setCdx16(m=>({...m,[r.scan]:e.target.value as Cdx16Mode}))} title={noAi?"No AI models found in this repository":"Contents of the CycloneDX 1.6 file"} style={{fontSize:12,padding:"6px 8px",borderRadius:7,background:C.surface2,color:C.tp,border:`1px solid ${C.bd}`,cursor:"pointer",maxWidth:200}}><option value="sbom">SBOM</option><option value="sbom+ai" disabled={noAi}>{"SBOM + AI BOM"+(noAi?why:"")}</option><option value="ai" disabled={noAi}>{"AI BOM"+(noAi?why:"")}</option></select>
            {btn("CycloneDX 1.6",false,()=>doExport(r.scan,info=>buildCycloneDX16(md,r.url,r.pkgs,r.rels,r.vulns,pkgById,kev7Lookup,enisaLookup,epssLookup,r.label,r.models,info),`${r.label}-${CDX16_FILE[md]}.json`))}
          </span>);})()}
        </div>)}
        {pending.map(r=><div key={r.scan} style={{display:"flex",alignItems:"center",gap:16,padding:"16px 18px",borderBottom:`1px solid ${C.bd}`,opacity:0.45}}>
          {gh}
          <div style={{flex:1,minWidth:0}}>
            <div style={{fontSize:13.5,fontWeight:500,color:C.tp,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}}>{shortUrl(r.url)}</div>
            <div style={{fontSize:11.5,color:C.tt,marginTop:2}}>{metaByScan[r.scan]?"Scanning… · not yet exportable":"waiting for scan metadata"}</div>
          </div>
          <span style={{fontSize:10,fontWeight:600,color:C.ts,background:"rgba(148,163,184,0.1)",border:`1px solid ${C.bd2}`,borderRadius:5,padding:"2px 8px",whiteSpace:"nowrap"}} >SCANNING</span>
          <span style={{fontSize:11.5,color:C.tt}}>export available when complete</span>
        </div>)}
      </div>
    </div>
  );
}

// ── Uploaded SBOMs ───────────────────────────────────────────────
// Add SBOM and the re-match of an uploaded SBOM needed Grype's match of a
// given package list, which the platform dropped (design CC-64, answered by
// CC-122): this page is gone. Add SBOM is back as a stream target (AddSbom,
// SbomTargets).

export default function App({natsClient}:{natsClient:any;edgeXUID?:string;appXUID?:string;pageXUID?:string;isEditing?:boolean}){
  const{pkgs:pkgsRaw,rels,vulns:vulnsRaw,metaByScan,scanNames,connected,seeded,updatedAt,kev7Lookup:kev7LookupRaw,enisaLookup:enisaLookupRaw,epssLookup:epssLookupRaw,kev7Checked:kev7Scanned,enisaChecked:enisaScanned,epssChecked:epssScanned,analysers,feedDown:scanFeedDown,reask,reloadRows,scanState,arriving}=useSbomData(natsClient);
  // The hand-added findings' side of each feed (T2178, REQ-002 R-108): pending until their list and the feed's read for their CVEs answered;
  // a refused read is the feed unavailable (merged into feedDown) and is read again a minute later.
  const [manualFeed,setManualFeed]=useState<Record<"epss"|"kev"|"enisa",ManualFeed>>({epss:"pending",kev:"pending",enisa:"pending"});
  const [manualDown,setManualDown]=useState<Record<string,string>>({});
  const [manualVulns,setManualVulns]=useState<VulnRow[]>([]);
  const [manualPkgsApp,setManualPkgsApp]=useState<PkgRow[]>([]);
  const [manualEnrich,setManualEnrich]=useState<{epss:Record<string,any>;kev:Record<string,any>;enisa:Record<string,any>}>({epss:{},kev:{},enisa:{}});
  useEffect(()=>{const nc:any=natsClient;if(!nc?.queryGraphRecords)return;let live=true;let seq=0;const retry=makeFeedRetry(()=>{if(live)load();});const load=async()=>{const me=++seq;const cur=()=>live&&me===seq;try{const pr:any=await nc.queryGraphRecords({tablespaceXUID:"tab3a99cf4b2b4be3849fa7ad87d09ae4",query:{mode:"flat",fields:["f_t61474dd45cae4761aac390555dfffce8","f_td342a97acca0442db35eac43abbbaf77","f_tdc526426eca9448aadd710c227984be9","f_t9b26cf33b73f449cb7380fa3f56dd593","f_tf5a88d0d06ac4d308e287b599b21f4f1","f_t02029b08d8464fe084aa907e2f023f2a","f_tf654183945b846caac809afa65b92a51","f_tce2da8886f2549ada558db9349ddc051 { xuid }"],first:5000}});const vr:any=await nc.queryGraphRecords({tablespaceXUID:"tc63e94fe91e54ec0a1d47e67e0a32705",query:{mode:"flat",fields:["f_tc82efa3fac7943c8a6e09596ef3bc6f5","f_t42c617bfad1a40c78fa18965d05a8391","f_td577984ea1d9413e9833a2b3b1759bd7","f_t57d1f1d1f77848acaffdeb1a0fe89a55","f_t27e2f497a1114af9896ca0c9d39ac245","f_tf0545e53e6354add893afb7fd77c3e62"],first:20000}});const vmap:Record<string,any>={};for(const v of ((vr?.rows||[]) as any[]))vmap[v.xuid]={cve:v.f_tc82efa3fac7943c8a6e09596ef3bc6f5,severity:v.f_t42c617bfad1a40c78fa18965d05a8391,score:v.f_td577984ea1d9413e9833a2b3b1759bd7,fixed_version:v.f_t57d1f1d1f77848acaffdeb1a0fe89a55,description:v.f_t27e2f497a1114af9896ca0c9d39ac245,cve_urls:v.f_tf0545e53e6354add893afb7fd77c3e62};const out:VulnRow[]=[];const mp:PkgRow[]=[];for(const p of ((pr?.rows||[]) as any[])){const pid=String(p.f_t61474dd45cae4761aac390555dfffce8||"");const su=String(p.f_td342a97acca0442db35eac43abbbaf77||"");mp.push({pkg_id:pid,name:String(p.f_tdc526426eca9448aadd710c227984be9||""),version:String(p.f_t9b26cf33b73f449cb7380fa3f56dd593||""),type:String(p.f_tf5a88d0d06ac4d308e287b599b21f4f1||""),language:String(p.f_t02029b08d8464fe084aa907e2f023f2a||""),location:String(p.f_tf654183945b846caac809afa65b92a51||""),source_url:su} as PkgRow);for(const l of ((p.f_tce2da8886f2549ada558db9349ddc051||[]) as any[])){const v=vmap[l?.xuid];if(!v)continue;out.push({pkg_id:pid,source_url:su,cve:v.cve,vulnerability_id:v.cve,severity:v.severity,score:v.score,fixed_version:v.fixed_version,description:v.description,cve_urls:v.cve_urls} as VulnRow);}}const cvesArr=manualCves(out);if(cur()){setManualVulns(out);setManualPkgsApp(mp);if(!cvesArr.length){setManualFeed({epss:"none",kev:"none",enisa:"none"});setManualDown({});}else setManualFeed({epss:"pending",kev:"pending",enisa:"pending"});}if(cvesArr.length){const q=(ts:string,field:string)=>manualFeedRead(()=>nc.queryData({tablespaceXUID:ts,queryType:"ast_rows",query:{filter:{op:"in",field,value:cvesArr},limit:cvesArr.length}}));const got=await Promise.all([q("t86a65839c58c4a5192dfb52eba20c0e3","cve"),q("t4a05d3e32af64685b5c8fb2415dd6bfe","cveID"),q("td9916c6ae3b844bf9c5142c792399a3b","cve_id")]);const rowsOf=(g:any):any[]=>"rows" in g?g.rows:[];const[eR,kR,nR]=got.map(rowsOf);const{feed:st,down:dn}=manualFeedState(["epss","kev","enisa"] as const,got);if(!cur())return;setManualFeed(st);setManualDown(dn);if(Object.keys(dn).length)retry.schedule();const e:Record<string,any>={},k:Record<string,any>={},n:Record<string,any>={};for(const r of eR){const c=String(r?.cve??r?.cve_id??"").toUpperCase();if(c)e[c]={cve_id:c,epss_score:String(r?.epss??"")};}for(const r of kR){const c=String(r?.cveID??r?.cve_id??"").toUpperCase();if(c)k[c]={cve_id:c};}for(const r of nR){const c=String(r?.cve_id??"").toUpperCase();if(c)n[c]=r;}setManualEnrich(prev=>({epss:"down" in got[0]?prev.epss:e,kev:"down" in got[1]?prev.kev:k,enisa:"down" in got[2]?prev.enisa:n}));}}catch(err){console.warn("manualVulns load failed",err);if(live)retry.schedule();}};_manualRefresh=load;load();return()=>{live=false;retry.clear();_manualRefresh=null;};},[natsClient]);
  const feedDown=useMemo(()=>({...manualDown,...scanFeedDown}),[manualDown,scanFeedDown]);
  const checked=(k:"epss"|"kev"|"enisa",scanned:boolean)=>feedChecked({scanned,scannedAny:vulnsRaw.length>0,seeded,manual:manualFeed[k]});
  const kev7Checked=checked("kev",kev7Scanned),enisaChecked=checked("enisa",enisaScanned),epssChecked=checked("epss",epssScanned);
  const vulns=useMemo(()=>[...vulnsRaw,...manualVulns],[vulnsRaw,manualVulns]);
  const pkgs=useMemo(()=>[...pkgsRaw,...manualPkgsApp],[pkgsRaw,manualPkgsApp]);
  const kev7Lookup=useMemo(()=>({...kev7LookupRaw,...manualEnrich.kev}),[kev7LookupRaw,manualEnrich]);
  const enisaLookup=useMemo(()=>({...enisaLookupRaw,...manualEnrich.enisa}),[enisaLookupRaw,manualEnrich]);
  const epssLookup=useMemo(()=>({...epssLookupRaw,...manualEnrich.epss}),[epssLookupRaw,manualEnrich]);
  // Start from the URL's ?nav=, not "dashboard": the effect below writes `page` back into the
  // URL, and in development React runs effects twice, so a "dashboard" default overwrote a
  // deep link (repos?nav=feeds) before the second read — every ?nav= link landed on Dashboard.
  const[page,setPage]=useState<NavPage>(()=>{try{return homeSection(new URL(window.location.href).searchParams.get("nav"))||"dashboard";}catch(e){return "dashboard";}});const[repoSel,setRepoSel]=useState<string|null>(null);
  useEffect(()=>{const apply=()=>{try{const u=new URL(window.location.href);const p=homeSection(u.searchParams.get("nav")||u.hash.replace(/^#\/?/,""));if(p){setPage(p);setRepoSel(null);}}catch(e){}};apply();window.addEventListener("popstate",apply);window.addEventListener("hashchange",apply);return()=>{window.removeEventListener("popstate",apply);window.removeEventListener("hashchange",apply);};},[]);
  useEffect(()=>{try{const u=new URL(window.location.href);if(u.searchParams.get("nav")!==page){u.searchParams.set("nav",page);window.history.replaceState(null,"",u.toString());}}catch(e){}},[page]);
  const pickRepo=(name:string)=>{setRepoSel(name);setPage("repos");};const backToRepos=()=>setRepoSel(null);
  const M=useMemo(()=>scopeMetrics(vulns,kev7Lookup,enisaLookup,epssLookup),[vulns,kev7Lookup,enisaLookup,epssLookup]);const kevTotal=M.exploited;
  // The badge, the Sources cards and a source's page wait for CISA KEV and ENISA EUVD as the Dashboard does (R-108, answer A; T2212).
  // Whether EPSS (R-115), CISA KEV and ENISA EUVD hold rows (R-108): read while a feed is not "rows" and not unavailable,
  // again every minute while refused ("pending") or "empty"; going unavailable makes it "pending" again.
  const epssDown="epss" in feedDown,kevDown="kev" in feedDown,enisaDown="enisa" in feedDown;
  const [feedRows,setFeedRows]=useState<Record<"epss"|"kev"|"enisa","pending"|"rows"|"empty">>({epss:"pending",kev:"pending",enisa:"pending"});
  const rowsRef=useRef(feedRows);rowsRef.current=feedRows;const wasEmpty=useRef({epss:false,kev:false,enisa:false}); // read empty since its last re-ask, kept through "pending"
  const [rowsTick,setRowsTick]=useState(0);const rowsRetry=useRef<FeedRetry|null>(null);
  useEffect(()=>{const r=makeFeedRetry(()=>setRowsTick(t=>t+1));rowsRetry.current=r;return()=>{r.clear();rowsRetry.current=null;};},[]);
  useEffect(()=>{if(epssDown||kevDown||enisaDown)setFeedRows(r=>({epss:epssDown?"pending":r.epss,kev:kevDown?"pending":r.kev,enisa:enisaDown?"pending":r.enisa}));},[epssDown,kevDown,enisaDown]);
  useEffect(()=>{if(!natsClient?.queryData)return;let live=true;
    const ks=(["epss","kev","enisa"] as const).filter(k=>!({epss:epssDown,kev:kevDown,enisa:enisaDown})[k]&&rowsRef.current[k]!=="rows");if(!ks.length)return;
    (async()=>{const next:Partial<Record<"epss"|"kev"|"enisa","rows"|"empty">>={};let again=false;
      for(const k of ks){const st=await newestRowState(()=>natsClient.queryData({tablespaceXUID:{epss:EPSS_TS,kev:KEV7_TS,enisa:ENISA_TS}[k],queryType:"ast_rows",query:{filter:null,order_by:[{target:{field:"_system_ts"},direction:"DESC"}],limit:1}}));
        if(st.kind==="unavailable"){again=true;continue;}
        if(st.kind==="empty"){next[k]="empty";wasEmpty.current[k]=true;again=true;continue;}
        next[k]="rows";if(wasEmpty.current[k]&&live){wasEmpty.current[k]=false;setManualFeed(p=>({...p,[k]:"pending"}));reask(k);_manualRefresh?.();}} // the hand-added side waits too, before "rows" lands: no count from the empty pass shows
      if(!live)return;setFeedRows(r=>({...r,...next}));if(again)rowsRetry.current?.schedule();})();
    return()=>{live=false;};
  },[natsClient,epssDown,kevDown,enisaDown,rowsTick,reask]);
  // A feed holds the counts only where a finding has a CVE to check (the CVEs the feed passes ask, not a GHSA id); "pending" counts as still being checked.
  const hasCve=useMemo(()=>vulns.some(v=>cvesFrom(v).length>0),[vulns]);
  const kevReady=kev7Checked&&(!hasCve||feedRows.kev!=="pending"),enisaReady=enisaChecked&&(!hasCve||feedRows.enisa!=="pending");
  const kevEmpty=hasCve&&feedRows.kev==="empty",enisaEmpty=hasCve&&feedRows.enisa==="empty";
  // EPSS loads until it answered for every CVE from a table that holds rows; with no CVE to check it is ready (R-115).
  const epssLoading=dashboardFeedLoading({kevChecked:kev7Checked,kevRows:0,enisaChecked,enisaRows:0,epssChecked,epssRows:Object.keys(epssLookup).length,epssWait:hasCve&&(epssDown||feedRows.epss!=="rows")}).epss;
  const exWait=exploitedWait({kevChecked:kevReady,enisaChecked:enisaReady,kevDown,enisaDown,kevEmpty,enisaEmpty});

  return(
    <ScanCtx.Provider value={scanState}>
    <div style={{fontFamily:"'Inter',-apple-system,sans-serif",background:C.bg,minHeight:"100vh",color:C.tp,display:"flex",flexDirection:"column"}}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
        * { box-sizing:border-box; margin:0; padding:0; }
        @keyframes dkpulse { 0%,100%{opacity:1} 50%{opacity:0.4} }
        @keyframes pulse   { 0%,100%{opacity:1} 50%{opacity:0.4} }
        @keyframes spin    { to { transform: rotate(360deg); } }
        @keyframes dkslide { 0%{left:-40%} 100%{left:100%} }
        @keyframes dkglow  { 0%,100%{box-shadow:0 0 0 0 rgba(251,146,60,0.35)} 50%{box-shadow:0 0 0 4px rgba(251,146,60,0)} }
        input::placeholder { color:${C.tt}; }
        ::-webkit-scrollbar { width:4px; height:4px; }
        ::-webkit-scrollbar-track { background:transparent; }
        ::-webkit-scrollbar-thumb { background:rgba(148,163,184,0.2); border-radius:2px; }
      `}</style>

      {/* Header */}
      <div style={{height:72,display:"flex",alignItems:"center",justifyContent:"space-between",padding:"0 24px 0 0",background:"linear-gradient(135deg, #0d1b35 0%, #111827 40%, #0d1635 100%)",borderBottom:"1px solid rgba(91,157,255,0.2)",flexShrink:0,zIndex:10,boxShadow:"0 1px 24px rgba(0,0,0,0.5)",position:"relative",overflow:"hidden"}}>
        <div style={{position:"absolute",top:-20,left:200,width:300,height:80,background:"rgba(91,157,255,0.07)",borderRadius:"50%",filter:"blur(30px)",pointerEvents:"none"}}/>
        <div style={{position:"absolute",top:-10,right:400,width:200,height:60,background:"rgba(167,139,250,0.06)",borderRadius:"50%",filter:"blur(20px)",pointerEvents:"none"}}/>
        <div style={{width:230,display:"flex",alignItems:"center",gap:12,padding:"0 20px",flexShrink:0}}>
          <div style={{width:38,height:38,borderRadius:10,background:"linear-gradient(135deg,#5b9dff,#a78bfa)",display:"flex",alignItems:"center",justifyContent:"center",boxShadow:"0 0 18px rgba(91,157,255,0.5)",flexShrink:0}}>
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#fff" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>
          </div>
        </div>
        <div style={{flex:1,display:"flex",alignItems:"center",justifyContent:"center"}}>
          <div style={{fontSize:20,fontWeight:800,letterSpacing:"0.1em",textTransform:"uppercase",background:"linear-gradient(90deg, #93c5fd 0%, #c4b5fd 50%, #93c5fd 100%)",WebkitBackgroundClip:"text",WebkitTextFillColor:"transparent",backgroundClip:"text",filter:"drop-shadow(0 0 12px rgba(91,157,255,0.4))"}}>Vulnerability Management</div>
        </div>
        <div style={{display:"flex",alignItems:"center",gap:12}}>
          {/* App-wide count over every source. A repo's own KEV/ENISA tile is scoped to
              that repo, so the two legitimately differ — say "across all sources" here
              rather than leaving a bare number that reads as a contradiction. */}
          {exWait?<div data-testid="exploited-wait" title={`No exploited count until CISA KEV and ENISA EUVD have both answered: ${exWait}`} style={{display:"inline-flex",alignItems:"center",gap:6,background:"rgba(251,146,60,0.08)",border:"1px solid rgba(251,146,60,0.25)",padding:"5px 12px",borderRadius:8,fontSize:12}}><FlameIcon size={14} color={C.kev}/><span style={{color:"#fdba74",fontWeight:700}}>…</span><span style={{color:"rgba(253,186,116,0.7)"}}>exploited · {exWait}</span></div>:kevTotal>0&&<div title={`${kevTotal} distinct CVEs on CISA KEV or ENISA KEV across every repository and uploaded SBOM`} style={{display:"inline-flex",alignItems:"center",gap:6,background:"rgba(251,146,60,0.15)",border:"1px solid rgba(251,146,60,0.4)",padding:"5px 12px",borderRadius:8,fontSize:12,boxShadow:"0 0 12px rgba(251,146,60,0.2)"}}><FlameIcon size={14} color={C.kev}/><span style={{color:"#fdba74",fontWeight:700}}>{kevTotal}</span><span style={{color:"rgba(253,186,116,0.7)"}}>exploited across all sources</span></div>}
          <span style={{display:"inline-flex",alignItems:"center",gap:6,fontSize:12,color:connected?C.ok:C.tt,background:connected?"rgba(52,211,153,0.12)":"rgba(148,163,184,0.08)",padding:"5px 12px",borderRadius:8,border:`1px solid ${connected?"rgba(52,211,153,0.3)":C.bd}`}}>
            <span style={{width:7,height:7,borderRadius:"50%",background:connected?C.ok:C.tt,display:"inline-block",animation:connected?"dkpulse 1.8s ease infinite":"none"}}/>
            <LiveClock connected={connected}/>
          </span>
        </div>
      </div>

      <div style={{display:"flex",flex:1,overflow:"hidden"}}>
        {/* Sidebar */}
        <div style={{width:230,background:C.sidebar,borderRight:`1px solid ${C.bd}`,display:"none",flexDirection:"column",flexShrink:0,overflowY:"auto"}}>
          <div style={{padding:"16px 12px 8px"}}>
            {NAV_ITEMS.slice(0,-1).map((item,idx)=>{
              const active=page===item.id;const showHdr=idx===0||NAV_ITEMS[idx-1].group!==item.group;
              return(
                <Fragment key={item.id}>
                {showHdr&&<div style={{fontSize:10,color:C.tt,fontWeight:600,letterSpacing:"0.1em",padding:idx===0?"0 8px 6px":"14px 8px 6px"}}>{item.group.toUpperCase()}</div>}
                <button onClick={()=>{setPage(item.id);if(item.id!=="repos")setRepoSel(null);}}
                  style={{display:"flex",alignItems:"center",gap:10,width:"100%",padding:"9px 10px",borderRadius:8,border:"none",cursor:"pointer",background:active?"rgba(91,157,255,0.12)":"transparent",color:active?C.acc:C.ts,fontSize:13.5,fontWeight:active?600:400,marginBottom:2,textAlign:"left",transition:"background 0.12s,color 0.12s"}}
                  onMouseEnter={e=>{if(!active)(e.currentTarget as HTMLButtonElement).style.background="rgba(148,163,184,0.06)";}}
                  onMouseLeave={e=>{if(!active)(e.currentTarget as HTMLButtonElement).style.background="transparent";}}
                >
                  <NavIcon id={item.icon} size={17} color={active?C.acc:C.ts}/>
                  {item.label}
                  {active&&<div style={{marginLeft:"auto",width:3,height:16,borderRadius:2,background:C.acc}}/>}
                </button>
                </Fragment>
              );
            })}
          </div>
          <div style={{margin:"8px 12px 8px",padding:"12px",background:C.surface,borderRadius:10,border:`1px solid ${C.bd}`}}>
            <div style={{fontSize:10,color:C.tt,fontWeight:600,letterSpacing:"0.08em",marginBottom:10}}>LIVE STATS</div>
            {[
              {label:"Sources",value:scanNames.length||"—"},
              {label:"Packages",value:pkgs.length||"—"},
              {label:"Findings",value:M.findings||"—",red:M.findings>0},
              {label:"Vulns",value:M.distinctVulns||"—",red:M.distinctVulns>0},
              {label:"Exploited",value:exWait&&M.cves.size>0?"…":M.exploited||"—",orange:!exWait&&M.exploited>0},
              {label:"CISA KEV",value:!kev7Checked&&Object.keys(kev7Lookup).length===0?"…":M.kevMatched},
              {label:"ENISA KEV",value:!enisaChecked&&Object.keys(enisaLookup).length===0?"…":M.enisaMatched},
              {label:"EPSS ≥50%",value:epssLoading?"…":M.highEpss},
            ].map((s,i)=>(
              <div key={i} style={{display:"flex",justifyContent:"space-between",alignItems:"center",marginBottom:i<7?6:0}}>
                <span style={{fontSize:11,color:C.tt}}>{s.label}</span>
                <span style={{fontSize:12,fontWeight:600,color:(s as any).orange?C.kev:(s as any).red?C.dng:C.ts,fontVariantNumeric:"tabular-nums"}}>{s.value}</span>
              </div>
            ))}
          </div>
          <div style={{padding:"0 12px",marginTop:"auto",paddingBottom:16}}>
            <div style={{fontSize:10,color:C.tt,fontWeight:600,letterSpacing:"0.1em",padding:"0 8px",marginBottom:6}}>SYSTEM</div>
            {NAV_ITEMS.slice(-1).map(item=>{const active=page===item.id;return<button key={item.id} onClick={()=>setPage(item.id)} style={{display:"flex",alignItems:"center",gap:10,width:"100%",padding:"9px 10px",borderRadius:8,border:"none",cursor:"pointer",background:active?"rgba(91,157,255,0.12)":"transparent",color:active?C.acc:C.ts,fontSize:13.5,fontWeight:active?600:400,marginBottom:2,textAlign:"left"}}><NavIcon id={item.icon} size={17} color={active?C.acc:C.ts}/>{item.label}</button>;})}
          </div>
        </div>

        {/* Main */}
        <div style={{flex:1,overflowY:"auto",padding:"24px"}}>
          <FeedsUnavailable down={feedDown}/>
          {page==="dashboard"&&<DashboardPage pkgs={pkgs} vulns={vulns} scanNames={scanNames} metaByScan={metaByScan} connected={connected} kev7Lookup={kev7Lookup} enisaLookup={enisaLookup} epssLookup={epssLookup} kev7Checked={kevReady} enisaChecked={enisaReady} kevEmpty={kevEmpty} enisaEmpty={enisaEmpty} epssLoading={epssLoading}/>}
          {page==="repos"&&(repoSel?<RepoDetail exWait={exWait} scan={repoSel} onBack={backToRepos} pkgs={pkgs} rels={rels} vulns={vulns} metaByScan={metaByScan} updatedAt={updatedAt} kev7Lookup={kev7Lookup} enisaLookup={enisaLookup} epssLookup={epssLookup} natsClient={natsClient} analysers={analysers}/>:<RepoList arriving={arriving} exWait={exWait} onRemoved={reloadRows} natsClient={natsClient} scanNames={scanNames} pkgs={pkgs} vulns={vulns} metaByScan={metaByScan} onSelect={pickRepo} connected={connected} kev7Lookup={kev7Lookup} enisaLookup={enisaLookup} epssLookup={epssLookup} analysers={analysers} onAddRepo={()=>{setRepoSel(null);setPage("addrepo");}}/>)}
          {page==="ai-models"&&<AiModelsPage analysers={analysers}/>}
          {page==="addrepo"&&<AddRepoPage natsClient={natsClient} metaByScan={metaByScan} scans={analysers.scans} onSources={()=>{setRepoSel(null);setPage("repos");}}/>}
          {page==="addsbom"&&<AddSbomPage natsClient={natsClient} onSources={()=>{setRepoSel(null);setPage("repos");}}/>}
          {page==="products"&&<ProductsPage natsClient={natsClient} scanNames={scanNames} vulns={vulns} pkgs={pkgs} metaByScan={metaByScan} kev7Lookup={kev7Lookup} enisaLookup={enisaLookup} exWait={exWait} onPickSource={pickRepo}/>}
          {page==="vulns"&&<VulnsPage exWait={exWait} vulns={vulns} pkgs={pkgs} metaByScan={metaByScan} scanNames={scanNames} connected={connected} kev7Lookup={kev7Lookup} enisaLookup={enisaLookup} epssLookup={epssLookup}/>}
          {page==="remediation"&&<RemediationPage exWait={exWait} metaByScan={metaByScan} vulns={vulns} pkgs={pkgs} kev7Lookup={kev7Lookup} enisaLookup={enisaLookup} epssLookup={epssLookup} natsClient={natsClient} connected={connected} analysers={analysers}/>}
          {page==="threat"&&<ThreatIntelPage vulns={vulns} pkgs={pkgs} metaByScan={metaByScan} connected={connected} kev7Lookup={kev7Lookup} enisaLookup={enisaLookup} epssLookup={epssLookup} feedDown={feedDown} kev7Checked={kev7Checked} epssChecked={epssChecked} enisaChecked={enisaChecked} exWait={exWait} natsClient={natsClient}/>}
          {page==="feeds"&&<FeedsPage natsClient={natsClient} vulns={vulns} kev7Lookup={kev7Lookup} enisaLookup={enisaLookup} epssLookup={epssLookup}/>}
          {page==="export"&&<ExportPage vulns={vulns} pkgs={pkgs} rels={rels} metaByScan={metaByScan} scanNames={scanNames} connected={connected} kev7Lookup={kev7Lookup} enisaLookup={enisaLookup} epssLookup={epssLookup} analysers={analysers} natsClient={natsClient}/>}
          {page==="settings"&&<PlaceholderPage title="Settings" subtitle="Platform configuration and connection management."/>}
        </div>
      </div>
    </div>
    </ScanCtx.Provider>
  );
}