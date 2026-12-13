/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { findManifests, readComponents, readText, type Component } from "./components.js";

/** Something the project runs on or builds with, beyond its lockfile packages. */
export interface StackItem {
  kind: "runtime" | "image" | "service" | "action" | "terraform" | "framework";
  name: string;
  /** As the file states it; a value that does not start with a digit or a name tag is a range. */
  version: string;
  /** Product name on endoflife.date, where one is known. */
  product?: string;
  cpe?: string;
  file: string;
  line?: number;
}

export interface Stack {
  items: StackItem[];
  packages: Component[];
  /** Lines that name something without saying which version. */
  notIdentified: { file: string; line: number; text: string; why: string }[];
}

const CPE: Record<string, string> = {
  nodejs: "a:nodejs:node.js", python: "a:python:python", ruby: "a:ruby-lang:ruby", php: "a:php:php", go: "a:golang:go", dotnet: "a:microsoft:.net",
  postgresql: "a:postgresql:postgresql", mysql: "a:oracle:mysql", mariadb: "a:mariadb:mariadb", mongodb: "a:mongodb:mongodb", redis: "a:redis:redis",
  nginx: "a:f5:nginx", rabbitmq: "a:vmware:rabbitmq", elasticsearch: "a:elastic:elasticsearch", "apache-kafka": "a:apache:kafka",
  debian: "o:debian:debian_linux", ubuntu: "o:canonical:ubuntu_linux", "alpine-linux": "o:alpinelinux:alpine_linux", kubernetes: "a:kubernetes:kubernetes",
  django: "a:djangoproject:django", rails: "a:rubyonrails:rails"
};

/** Official image names (Docker Hub library) and the product each one holds. */
const IMAGES: Record<string, string> = {
  node: "nodejs", python: "python", ruby: "ruby", php: "php", golang: "go", postgres: "postgresql", mysql: "mysql", mariadb: "mariadb", mongo: "mongodb",
  redis: "redis", nginx: "nginx", rabbitmq: "rabbitmq", elasticsearch: "elasticsearch", kafka: "apache-kafka", "apache/kafka": "apache-kafka", debian: "debian", ubuntu: "ubuntu", alpine: "alpine-linux",
  "eclipse-temurin": "eclipse-temurin", amazoncorretto: "amazon-corretto", sapmachine: "sapmachine", "azul/zulu-openjdk": "azul-zulu", "azul/zulu-openjdk-alpine": "azul-zulu"
};

/** `java temurin-17.0.2+8` in .tool-versions. */
const JAVA: Record<string, string> = { temurin: "eclipse-temurin", corretto: "amazon-corretto", zulu: "azul-zulu", liberica: "bellsoft-liberica", sapmachine: "sapmachine", "oracle": "oracle-jdk" };

const FRAMEWORKS: Record<string, string> = {
  "npm:@angular/core": "angular", "npm:vue": "vue", "npm:react": "react", "gem:rails": "rails", "pypi:django": "django",
  "composer:laravel/framework": "laravel", "maven:org.springframework.boot:spring-boot": "spring-boot"
};

const ENGINES: Record<string, string> = { postgres: "postgresql", mysql: "mysql", mariadb: "mariadb", redis: "redis" };
const TOOLS: Record<string, string> = { nodejs: "nodejs", node: "nodejs", python: "python", ruby: "ruby", php: "php", golang: "go", go: "go", postgres: "postgresql", redis: "redis" };
const RUNTIME_FILES = new Set([".nvmrc", ".node-version", ".python-version", "runtime.txt", ".ruby-version", ".tool-versions", "Gemfile", "go.mod", "global.json", "package.json", "composer.json", "pom.xml", "build.gradle", "build.gradle.kts", "Chart.yaml"]);

const wanted = {
  has: (name: string, rel: string): boolean => RUNTIME_FILES.has(name) || /^Dockerfile(\..+)?$|\.dockerfile$|\.(ya?ml|tf)$/i.test(name) || rel.startsWith(".github/workflows/")
};

type Add = (item: Omit<StackItem, "file" | "cpe">) => void;
type Unknown = (line: number, text: string, why: string) => void;

/** An image reference such as `postgres:12.3-alpine`; the digest is not a version. */
function image(ref: string, line: number, add: Add, unknown: Unknown): void {
  if (/[${}]/.test(ref)) return unknown(line, ref, "the image name is built from a variable");
  const bare = ref.split("@")[0];
  const colon = bare.lastIndexOf(":");
  const tagged = colon > bare.lastIndexOf("/");
  const name = (tagged ? bare.slice(0, colon) : bare).replace(/^(docker\.io\/)?(library\/)?/, "");
  const tag = tagged ? bare.slice(colon + 1) : "";
  if (!tag || tag === "latest") return unknown(line, ref, "no version tag");
  const product = IMAGES[name];
  const version = product ? (/^v?(\d+(?:\.\d+)*)/.exec(tag)?.[1] ?? tag.split("-")[0]) : tag;
  add({ kind: "image", name, version, ...(product ? { product } : {}), line });
}

function terraform(lines: string[], add: Add): void {
  const open: { header: string; line: number; attrs: Map<string, { value: string; line: number }> }[] = [];
  for (let i = 0; i < lines.length; i++) {
    const text = lines[i].replace(/(^|\s)(#|\/\/).*$/, "");
    const attr = /^\s*([\w-]+)\s*=\s*"([^"]*)"/.exec(text);
    if (attr) open.at(-1)?.attrs.set(attr[1], { value: attr[2], line: i + 1 });
    if (/\{\s*$/.test(text)) open.push({ header: text.trim(), line: i + 1, attrs: new Map() });
    else if (/^\s*\}/.test(text)) {
      const block = open.pop();
      if (!block) continue;
      const get = (k: string) => block.attrs.get(k);
      const engine = get("engine"), engineVersion = get("engine_version"), version = get("version"), source = get("source");
      if (engine && engineVersion) {
        const product = ENGINES[engine.value];
        add({ kind: "service", name: engine.value, version: engineVersion.value, ...(product ? { product } : {}), line: engineVersion.line });
      }
      if (/"aws_eks_cluster"/.test(block.header) && version) add({ kind: "service", name: "amazon-eks", version: version.value, product: "amazon-eks", line: version.line });
      const gke = get("min_master_version");
      if (/"google_container_cluster"/.test(block.header) && gke) add({ kind: "service", name: "google-kubernetes-engine", version: gke.value, product: "google-kubernetes-engine", line: gke.line });
      if (source && version) add({ kind: "terraform", name: source.value, version: version.value, line: version.line });
      const required = get("required_version");
      if (required) add({ kind: "terraform", name: "terraform", version: required.value, product: "terraform", line: required.line });
    }
  }
}

function read(rel: string, text: string, add: Add, unknown: Unknown): void {
  const name = rel.split("/").pop()!;
  const lines = text.split(/\r?\n/);
  const runtime = (product: string, version: string, line: number, label = product) => {
    const v = version.trim().replace(/^v(?=\d)/, "");
    if (/^[\d<>=~^*]/.test(v)) add({ kind: "runtime", name: label, version: v.slice(0, 60), product, line });
    else if (v) unknown(line, v.slice(0, 80), `${label} version is not a number`);
  };
  const each = (pattern: RegExp, found: (m: RegExpExecArray, line: number) => void) => lines.forEach((l, i) => {
    const m = pattern.exec(l);
    if (m) found(m, i + 1);
  });
  const json = (): Record<string, any> | undefined => {
    try {
      return JSON.parse(text) as Record<string, any>;
    } catch {
      return undefined;
    }
  };
  const lineOf = (needle: string): number => Math.max(1, lines.findIndex((l) => l.includes(needle)) + 1);

  if (name === ".nvmrc" || name === ".node-version") runtime("nodejs", lines[0] ?? "", 1);
  else if (name === ".python-version") runtime("python", lines[0] ?? "", 1);
  else if (name === ".ruby-version") runtime("ruby", (lines[0] ?? "").replace(/^ruby-/, ""), 1);
  else if (name === "runtime.txt") each(/^python-(\d[\d.]*)/, (m, n) => runtime("python", m[1], n));
  else if (name === ".tool-versions") each(/^\s*([\w-]+)\s+(\S+)/, (m, n) => {
    const java = m[1] === "java" ? /^([a-z]+)-(?:jre-)?(\d[\d.]*)/.exec(m[2]) : null;
    if (java && JAVA[java[1]]) runtime(JAVA[java[1]], java[2], n, "java");
    else if (TOOLS[m[1]]) runtime(TOOLS[m[1]], m[2], n);
    else unknown(n, `${m[1]} ${m[2]}`.slice(0, 80), "tool not known");
  });
  else if (name === "Gemfile") each(/^\s*ruby\s+["']([^"']+)["']/, (m, n) => runtime("ruby", m[1], n));
  else if (name === "go.mod") each(/^go\s+(\d[\d.]*)/, (m, n) => runtime("go", m[1], n));
  else if (name === "global.json") {
    const v = json()?.sdk?.version;
    // SDK 8.0.100 belongs to .NET 8.0.
    if (typeof v === "string") runtime("dotnet", v, lineOf(v), "dotnet-sdk");
  } else if (name === "package.json") {
    const v = json()?.engines?.node;
    if (typeof v === "string") runtime("nodejs", v, lineOf('"node"'));
  } else if (name === "composer.json") {
    const v = json()?.require?.php;
    if (typeof v === "string") runtime("php", v, lineOf('"php"'));
  } else if (name === "pom.xml") {
    each(/<(?:java\.version|maven\.compiler\.release)>\s*(\d[\d.]*)\s*</, (m, n) => add({ kind: "runtime", name: "java", version: m[1], line: n }));
  } else if (name === "build.gradle" || name === "build.gradle.kts") {
    each(/(?:sourceCompatibility|targetCompatibility|jvmTarget)\s*=\s*["']?(\d+(?:\.\d+)*)/, (m, n) => add({ kind: "runtime", name: "java", version: m[1], line: n }));
    each(/JavaLanguageVersion\.of\(\s*(\d+)\s*\)/, (m, n) => add({ kind: "runtime", name: "java", version: m[1], line: n }));
  } else if (/^Dockerfile(\..+)?$|\.dockerfile$/i.test(name)) {
    const stages = new Set<string>();
    each(/^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?/i, (m, n) => {
      if (m[1] !== "scratch" && !stages.has(m[1].toLowerCase())) image(m[1], n, add, unknown);
      if (m[2]) stages.add(m[2].toLowerCase());
    });
  } else if (name.endsWith(".tf")) terraform(lines, add);
  else if (name === "Chart.yaml") {
    let dep = "";
    each(/^\s*(-\s+)?(name|version):\s*["']?([^\s"'#]+)/, (m, n) => {
      if (m[2] === "name") dep = /^\s/.test(lines[n - 1]) || m[1] ? m[3] : "";
      else if (dep && (/^\s/.test(lines[n - 1]) || m[1])) add({ kind: "service", name: `helm:${dep}`, version: m[3], line: n });
    });
  } else if (rel.startsWith(".github/workflows/")) {
    each(/^\s*(?:-\s+)?uses:\s*["']?([\w.-]+\/[\w./-]+)@([\w./-]+)/, (m, n) => add({ kind: "action", name: m[1], version: m[2], line: n }));
    each(/^\s*(?:-\s+)?image:\s*["']?([^\s"'#]+)/, (m, n) => image(m[1], n, add, unknown));
  } else if (/^(services|apiVersion|kind):/m.test(text)) {
    // `image:` means something else in other YAML, so only compose and Kubernetes files are read.
    each(/^\s*(?:-\s+)?image:\s*["']?([^\s"'#]+)/, (m, n) => image(m[1], n, add, unknown));
  }
}

const order = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

export function readStack(root: string, skip: (rel: string) => boolean = () => false): Stack {
  const items: StackItem[] = [];
  const notIdentified: Stack["notIdentified"] = [];
  const cpe = (product: string | undefined, version: string) =>
    product && CPE[product] && /^\d[\w.]*$/.test(version) ? { cpe: `cpe:2.3:${CPE[product]}:${version}:*:*:*:*:*:*:*` } : {};
  for (const file of findManifests(root, skip, wanted)) {
    const text = readText(root, file);
    if (!text) continue;
    read(file, text, (item) => items.push({ ...item, ...cpe(item.product, item.version), file }), (line, what, why) => notIdentified.push({ file, line, text: what.slice(0, 120), why }));
  }
  const packages = readComponents(root, skip);
  for (const c of packages) {
    const product = FRAMEWORKS[`${c.ecosystem}:${c.name.toLowerCase()}`];
    if (product) items.push({ kind: "framework", name: c.name, version: c.version, product, ...cpe(product, c.version), file: c.path });
  }
  items.sort((a, b) => order(a.kind, b.kind) || order(a.name, b.name) || order(a.version, b.version) || order(a.file, b.file) || (a.line ?? 0) - (b.line ?? 0));
  return { items, packages, notIdentified };
}

/** The inventory as CycloneDX components. Frameworks are already among the packages. */
export function stackComponents(stack: Stack): Component[] {
  const seen = new Set<string>();
  const extra = stack.items.flatMap((i): Component[] => {
    if (i.kind === "framework") return [];
    const ecosystem = i.kind === "image" ? "docker" : i.kind === "action" ? "github" : "generic";
    const key = `${ecosystem}\0${i.name}\0${i.version}`;
    if (seen.has(key)) return [];
    seen.add(key);
    return [{ ecosystem, name: i.name, version: i.version, path: i.file }];
  });
  return [...stack.packages, ...extra];
}
