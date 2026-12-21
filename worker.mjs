import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
import {schema} from './store.mjs';
import {authorize,PIN} from './verify.mjs';
import {transportSchema,processConsumeV2} from './queue-transport.mjs';
export class ReleaseStore extends DurableObject {
 constructor(ctx,env){super(ctx,env);schema(ctx.storage.sql);transportSchema(ctx.storage.sql)}
 async consumeEnvelope(envelope){
   try{return await processConsumeV2({envelope,requestKey:this.env.ARGOS_TRANSPORT_REQUEST_SPKI,pin:PIN,attestor:this.env.ARGOS_ATTESTOR_SPKI,storage:this.ctx.storage,check:input=>authorize(this.ctx.storage,input,PIN,this.env.ARGOS_ATTESTOR_SPKI)})}
   catch{return null}
 }
 async check(input){
   try{return await authorize(this.ctx.storage,input,PIN,this.env.ARGOS_ATTESTOR_SPKI)}
   catch{return false}
 }
}
export default class extends WorkerEntrypoint {
 fetch(){return new Response(null,{status:403})}
 async consumeEnvelope(envelope){
   try{return await this.env.AUTHORITY.getByName('voce-argos-v1').consumeEnvelope(envelope)}
   catch{return null}
 }
 async check(input){
   try{return await this.env.AUTHORITY.getByName('voce-argos-v1').check(input)===true}
   catch{return false}
 }
}
