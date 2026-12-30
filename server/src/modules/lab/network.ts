import {randomUUID} from 'node:crypto';
import {Router} from 'express';
import {and,desc,eq,sql} from 'drizzle-orm';
import {z} from 'zod';
import {networkInputSchema} from '@appsec/shared';
import type {AppDatabase} from '../../db/client.js';
import type {Config} from '../../config/index.js';
import {projects,networkCaptures as captures} from '../../db/schema/index.js';
import {approval} from '../projects/approvals.js';
import {InputError} from '../projects/source.js';
import {redactText} from '../ai/context.js';

export function networkRoutes(database:AppDatabase,config:Config){
  const router=Router({mergeParams:true});
  const db=database.db;
  const fields={id:captures.id,createdAt:captures.createdAt,primaryHost:captures.primaryHost,requests:captures.requests};
  const scope=(params:unknown)=>{
    const {projectId}=z.object({projectId:z.uuid()}).parse(params);
    const project=db.select().from(projects).where(eq(projects.id,projectId)).get();
    if(!project || approval(database,config,project)==='revoked'){
      throw new InputError('ASSET_DENIED','Select an approved asset',403);
    }
    return projectId;
  };
  const where=(params:unknown)=>and(eq(captures.projectId,scope(params)),
    eq(captures.id,z.object({id:z.uuid()}).parse(params).id));
  router.get('/',(req,res)=>{
    const data=db.select(fields).from(captures).where(eq(captures.projectId,scope(req.params)))
      .orderBy(desc(captures.createdAt),sql`network_captures.rowid desc`).all();
    res.json({data});
  });
  router.post('/',(req,res)=>{
    const projectId=scope(req.params);
    const metrics=networkInputSchema.parse(req.body);
    if(metrics.hosts.some(host=>redactText(host,[config.ai.openaiKey,config.githubToken])!==host)){
      throw new InputError('INVALID_HOST','Sensitive hostname rejected',400);
    }
    const row={id:randomUUID(),createdAt:new Date().toISOString(),primaryHost:metrics.hosts[metrics.primary]!,requests:metrics.rows.length};
    db.transaction(tx=>{
      const count=tx.select({n:sql<number>`count(*)`}).from(captures).where(eq(captures.projectId,projectId)).get()!;
      if(count.n>=50) throw new InputError('HISTORY_LIMIT','Delete an older capture before saving another.',409);
      tx.insert(captures).values({...row,projectId,metrics}).run();
    });
    res.status(201).json({data:row});
  });
  router.get('/:id',(req,res)=>{
    const row=db.select({metrics:captures.metrics}).from(captures).where(where(req.params)).get();
    if(!row) throw new InputError('NOT_FOUND','Capture unavailable',404);
    res.json({data:row.metrics});
  });
  router.delete('/:id',(req,res)=>{
    const row=db.delete(captures).where(where(req.params)).returning({id:captures.id}).get();
    if(!row) throw new InputError('NOT_FOUND','Capture unavailable',404);
    res.json({data:row});
  });
  return router;
}
