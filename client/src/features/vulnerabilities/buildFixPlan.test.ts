import {expect,it} from "vitest";
import type {FixSnapshot,Vulnerability,VulnerabilityInventory} from "@appsec/shared";
import {buildFixPlan} from "./buildFixPlan";

function fixture(){
 const entries=["a","b","c","d"].map((id,index)=>({
   id,findingId:id,name:id,version:"1.0.0",rule:"npm:123",severity:"high",observation:"observed" as const,
   fix:{direct:"parent",available:true,version:index===2?"3.0.0":"2.0.0",major:true},
 }));
 const scan:FixSnapshot={scanId:"scan",latestScanId:"scan",branch:null,createdAt:"today",projectId:"one",entries};
 const findings:Vulnerability[]=entries.map(({id})=>({
   id,projectId:"one",assetCriticality:"normal",suggestedPriority:"high",reviewStatus:"unreviewed",
   workflow:{status:"open",priority:id==="c"?"urgent":"unset"},
 } as Vulnerability));
 return {findings,fixSnapshots:[scan],coverage:[],assetRisks:[]} satisfies VulnerabilityInventory;
}
it("keeps conflicting target versions separate and honors manual priority over volume",()=>{
 const inventory=fixture();
 const groups=buildFixPlan(inventory,"","");
 expect(groups.map(g=>g.rows.length)).toEqual([1,3]);
 expect(groups[0]).toMatchObject({priority:"urgent",name:"parent",major:true});
 inventory.findings[2]!.workflow.priority="low";
 expect(buildFixPlan(inventory,"","")[0]?.rows.length).toBe(3);
 expect(buildFixPlan(inventory,"","other")).toEqual([]);
});
it("separates active work from historical evidence and exclusions",()=>{
 const inventory=fixture();
 inventory.findings[0]!.workflow.status="accepted_risk";
 inventory.findings[1]!.reviewStatus="false_positive";
 inventory.findings[2]!.workflow.status="resolved";
 expect(buildFixPlan(inventory,"","").flatMap(g=>g.rows.map(r=>r.id))).toEqual(["d"]);
 inventory.fixSnapshots[0]!.latestScanId="retest";
 inventory.fixSnapshots[0]!.entries[2]!.observation="not_observed";
 expect(buildFixPlan(inventory,"","")).toEqual([]);
 expect(buildFixPlan(inventory,"scan","").reduce((n,g)=>n+g.absent,0)).toBe(1);
});
