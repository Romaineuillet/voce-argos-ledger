import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
import {schema} from './store.mjs';
import {authorize,PIN} from './verify.mjs';
import {transportSchema,processConsumeV2,nativeConsume} from './queue-transport.mjs';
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
 async queue(batch){
   if(batch.queue!=='voce-argos-requests')return;
   for(const message of batch.messages){
     try{
       await nativeConsume({
         envelope:message.body, requestKey:this.env.ARGOS_TRANSPORT_REQUEST_SPKI,
         pin:PIN, attestor:this.env.ARGOS_ATTESTOR_SPKI,
         receiptKey:this.env.ARGOS_TRANSPORT_RECEIPT_SPKI,
         receiptPrivate:this.env.ARGOS_TRANSPORT_RECEIPT_PKCS8,
         consume:e=>this.env.AUTHORITY.getByName('voce-argos-v1').consumeEnvelope(e),
         reply:e=>this.env.RECEIPTS.send(e)
       });
     }catch{/* No affirmative receipt on error; never retry a possibly consumed authorization. */}
     message.ack();
   }
 }
 async consumeEnvelope(envelope){
   try{return await this.env.AUTHORITY.getByName('voce-argos-v1').consumeEnvelope(envelope)}
   catch{return null}
 }
 async check(input){
   try{return await this.env.AUTHORITY.getByName('voce-argos-v1').check(input)===true}
   catch{return false}
 }
}
