import { and, desc, eq, isNotNull } from 'drizzle-orm';
import type { Component, DependencySnapshot } from '@appsec/shared';
import type { AppDatabase } from '../../db/client.js';
import type { Config } from '../../config/index.js';
import { dependencySnapshots, scannerRuns, scans } from '../../db/schema/index.js';
import { redactText } from '../ai/context.js';
import { InputError, packageName, packageVersion } from './source.js';

// Only recognized single SPDX identifiers are retained. Expressions need review.
const known = new Set([
  'MIT', 'ISC', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', '0BSD', 'BlueOak-1.0.0',
  'Unlicense', 'CC0-1.0', 'CC-BY-4.0', 'CC-BY-3.0', 'Python-2.0', 'WTFPL', 'Zlib',
  'Artistic-2.0', 'MPL-2.0', 'EPL-2.0', 'EUPL-1.2', 'BSL-1.0', 'OFL-1.1',
  'GPL-2.0-only', 'GPL-2.0-or-later', 'GPL-3.0-only', 'GPL-3.0-or-later',
  'AGPL-3.0-only', 'AGPL-3.0-or-later', 'LGPL-2.1-only', 'LGPL-2.1-or-later',
  'LGPL-3.0-only', 'LGPL-3.0-or-later', 'MIT-0', 'Apache-1.1', 'Unicode-3.0',
]);
type Package = { name?:string; version?:string } & Partial<Record<
  'dependencies' | 'devDependencies' | 'optionalDependencies' | 'peerDependencies', Record<string,string>
>>;
type Match = { id:string; relativePath?:string|null; severity:string; ruleId:string };

export function captureDependencies(scanId:string, packages:Record<string,Package>,
  licenses:Map<string,string|null> | undefined, matches:Match[], config:Config):DependencySnapshot {
  const root = packages[''];
  const declarations = [root?.dependencies,root?.devDependencies,root?.optionalDependencies,root?.peerDependencies];
  const credentials = [config.ai.openaiKey,config.githubToken];
  const components = new Map<string,Component>();
  const locations = new Map<string,Component>();
  let omitted = 0;
  for (const [path, entry] of Object.entries(packages)) {
    if (!path) continue;
    const installed = path.split('node_modules/').at(-1)!;
    const name = entry.name ?? installed;
    const version = entry.version;
    if (!version || !packageName.safeParse(name).success || !packageVersion.safeParse(version).success ||
        redactText(name,credentials)!==name || redactText(version,credentials)!==version) {
      omitted++;
      continue;
    }
    const key = name+'@'+version;
    const item:Component = components.get(key) ?? {
      name,version,direct:false,instances:0,licenses:[],missing:false,unrecognized:false,matches:[],
    };
    item.instances++;
    if (path==='node_modules/'+installed && declarations.some(map=>map && Object.hasOwn(map,installed))) item.direct=true;
    const license = licenses?.get(path);
    if (license===undefined || license==='') item.missing=true;
    else if (!license || !known.has(license)) item.unrecognized=true;
    else if (!item.licenses.includes(license)) item.licenses.push(license);
    components.set(key,item);
    locations.set(path,item);
  }
  for (const finding of matches) {
    const item = locations.get(finding.relativePath ?? '');
    if (item && /^(npm:[1-9]\d*|transitive:.*)$/.test(finding.ruleId)) {
      item.matches.push({id:finding.id,severity:finding.severity,rule:redactText(finding.ruleId,credentials)});
    }
  }
  return {scanId,omitted,components:[...components.values()].sort((a,b)=>a.name.localeCompare(b.name)||a.version.localeCompare(b.version))};
}

export function inventoryHistory(database:AppDatabase, projectId:string, config:Config) {
  return database.db.select({scanId:scans.id,createdAt:scans.createdAt,branch:scans.sourceBranch,
    captured:isNotNull(dependencySnapshots.scanId).mapWith(Boolean)})
    .from(scans).innerJoin(scannerRuns,eq(scannerRuns.scanId,scans.id))
    .leftJoin(dependencySnapshots,eq(dependencySnapshots.scanId,scans.id))
    .where(and(eq(scans.projectId,projectId),eq(scannerRuns.scannerId,'npm-audit'),eq(scannerRuns.status,'completed')))
    .orderBy(desc(scans.createdAt)).all().map(row=>({...row,branch:row.branch &&
      redactText(row.branch,[config.githubToken,config.ai.openaiKey])}));
}

export function readInventory(database:AppDatabase,projectId:string,scanId:string){
  const row=database.db.select({inventory:dependencySnapshots.inventory}).from(dependencySnapshots)
    .innerJoin(scans,eq(dependencySnapshots.scanId,scans.id))
    .where(and(eq(scans.projectId,projectId),eq(scans.id,scanId))).get();
  if (!row) throw new InputError('NO_INVENTORY','No dependency snapshot for this asset and scan',404);
  return row.inventory;
}

export function cyclonedx(snapshot:DependencySnapshot){
  return {
    bomFormat:'CycloneDX',specVersion:'1.6',version:1,
    metadata:{component:{type:'application',name:'npm-project', 'bom-ref':'scan:'+snapshot.scanId},
      properties:[{name:'appsec:omitted',value:String(snapshot.omitted)}]},
    components:snapshot.components.map(item=>{
      const purl='pkg:npm/'+item.name.split('/').map(part=>encodeURIComponent(part)).join('/')+'@'+encodeURIComponent(item.version);
      const separator=item.name.indexOf('/');
      const license=item.licenses.length===1 && !item.unrecognized && !item.missing ? item.licenses[0] : undefined;
      return {
        type:'library','bom-ref':purl,purl,version:item.version,
        ...(separator<0 ? {name:item.name} : {group:item.name.slice(0,separator),name:item.name.slice(separator+1)}),
        ...(license ? {licenses:[{license:{id:license}}]} : {}),
        properties:[
          {name:'appsec:dependency',value:item.direct?'direct':'transitive'},
          {name:'appsec:instances',value:String(item.instances)},
          {name:'appsec:license',value:license?'declared':item.licenses.length?'conflicting':item.unrecognized?'unrecognized':'unknown'},
        ],
      };
    }),
  };
}
