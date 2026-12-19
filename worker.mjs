import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
import {schema} from './store.mjs';
import {authorize,PIN} from './verify.mjs';
export class ReleaseStore extends DurableObject {
 constructor(ctx,env){super(ctx,env);schema(ctx.storage.sql)}
 async check(input){
   try{return await authorize(this.ctx.storage,input,PIN,this.env.ARGOS_ATTESTOR_SPKI)}
   catch{return false}
 }
}
export default class extends WorkerEntrypoint {
 fetch(){return new Response(null,{status:403})}
 async check(input){
   try{return await this.env.AUTHORITY.getByName('voce-argos-v1').check(input)===true}
   catch{return false}
 }
}
