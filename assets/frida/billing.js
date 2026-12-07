// Read-only product metadata hook. No checkout or subscription update.
var dexLoader=null, ctxRef=null, clientRef=null;
var PRODUCTS=[];       // ultra0.py injects the selected catalog product list before execution.
var LIST_ONLY=true;
var PLAN_A_CATALOG=false;
var ACTIVITY_METHOD="auto"; // auto=choose then ActivityThread; choose/thread force one
function L(v){ Java.classFactory.loader=v; }
function S(o){ send(o); }

function periodRank(p){
  var m={"P1Y":12,"P12M":12,"P6M":6,"P3M":3,"P1M":1};
  return m[String(p)]||0;
}
function activityUsable(activity) {
  try {
    if (!activity || activity.isFinishing()) return false;
    // isDestroyed() has existed since API 17; older ROMs may not expose it.
    try { if (activity.isDestroyed()) return false; } catch (_) {}
    return true;
  } catch (e) { return false; }
}
function getActivity(){
  L(null);
  var found=null;
  // Always prefer the original Java.choose implementation when it works.
  if (ACTIVITY_METHOD !== "thread") {
    try {
      Java.choose("android.app.Activity", {
        onMatch:function(a){ if (!found && activityUsable(a)) found=a; },
        onComplete:function(){}
      });
      if (found) {
        S({ev:"activity_selected", method:"choose", name:String(found.getClass().getName())});
        return found;
      }
    } catch (e) {
      S({ev:"choose_err", m:String(e).slice(0,200)});
    }
  }
  if (ACTIVITY_METHOD !== "choose") {
    try {
      // mActivities exists on many Android/ART builds, but is private and
      // may be absent on some devices. Never guess a compatible Activity.
      var Thread=Java.use("android.app.ActivityThread");
      var current=Thread.currentActivityThread();
      if (!current) throw new Error("currentActivityThread unavailable");
      var records=current.mActivities.value;
      if (!records) throw new Error("mActivities unavailable");
      var Record=Java.use("android.app.ActivityThread$ActivityClientRecord");
      var count=records.size();
      for (var i=0;i<count;i++){
        try {
          var rec=Java.cast(records.valueAt(i), Record);
          var act=rec.activity.value;
          if (activityUsable(act)) { found=act; break; }
        } catch (recordErr) {}
      }
      if (found) {
        S({ev:"activity_selected", method:"thread", name:String(found.getClass().getName())});
        return found;
      }
    } catch (e) {
      S({ev:"activity_thread_err", m:String(e).slice(0,200)});
    }
  }
  S({ev:"no_activity", method:ACTIVITY_METHOD});
  return null;
}
function boot(){
 Java.perform(function(){
  try{
   L(null);
   ctxRef=Java.use("android.app.ActivityThread").currentApplication().getApplicationContext();
   var DexClassLoader=Java.use("dalvik.system.DexClassLoader");
   dexLoader=DexClassLoader.$new("/data/local/tmp/module_521.apk",
      ctxRef.getCodeCacheDir().getAbsolutePath(), null, ctxRef.getClassLoader());
   L(dexLoader);
   var BillingClient=Java.use("com.android.billingclient.api.BillingClient");
   var PUL=Java.use("com.android.billingclient.api.PurchasesUpdatedListener");
   var Lst=Java.registerClass({name:"rc.A"+Date.now(), implements:[PUL], methods:{
     onPurchasesUpdated:function(r,p){ S({ev:"purchase_cb", code:r.getResponseCode(), msg:String(r.getDebugMessage()||"")}); }}});
   var b=BillingClient.newBuilder(ctxRef);
   b.setListener(Lst.$new());
   try{ b.enablePendingPurchases(); }catch(e){}
   clientRef=b.build();
   var SLL=Java.use("com.android.billingclient.api.BillingClientStateListener");
   var SL=Java.registerClass({name:"rc.B"+Date.now(), implements:[SLL], methods:{
     onBillingSetupFinished:function(r){ S({ev:"setup", code:r.getResponseCode()});
        if(r.getResponseCode()===0) query();
        else if(PLAN_A_CATALOG) S({ev:"plan_a_catalog_done"}); },
     onBillingServiceDisconnected:function(){ S({ev:"disc"}); }}});
   clientRef.startConnection(SL.$new());
   S({ev:"connecting", products:PRODUCTS});
  }catch(e){ S({ev:"boot_err", m:String(e).slice(0,200)}); }
 });
}
function query(){
 try{
  L(dexLoader);
  var Prod=Java.use("com.android.billingclient.api.QueryProductDetailsParams$Product");
  var Params=Java.use("com.android.billingclient.api.QueryProductDetailsParams");
  var PDL=Java.use("com.android.billingclient.api.ProductDetailsResponseListener");
  var PL=Java.registerClass({name:"rc.C"+Date.now(), implements:[PDL], methods:{
    onProductDetailsResponse:function(res,list){
      S({ev:"pd", code:res.getResponseCode(), n:(list?list.size():0)});
      if(res.getResponseCode()!==0 || !list || list.size()===0) {
        if(PLAN_A_CATALOG) S({ev:"plan_a_catalog_done"});
        return;
      }
      L(dexLoader);
      var PD=Java.use("com.android.billingclient.api.ProductDetails");
      var SOD=Java.use("com.android.billingclient.api.ProductDetails$SubscriptionOfferDetails");
      var PP=Java.use("com.android.billingclient.api.ProductDetails$PricingPhase");
      for(var i=0;i<list.size();i++){
        var pd=Java.cast(list.get(i), PD);
        var pid=String(pd.getProductId());
        if(PLAN_A_CATALOG && PRODUCTS.indexOf(pid)===-1) continue;
        var offs=pd.getSubscriptionOfferDetails();
        if(!offs){ S({ev:"no_offers", product:pid}); continue; }
        for(var j=0;j<offs.size();j++){
          var o=Java.cast(offs.get(j), SOD);
          var ph=o.getPricingPhases().getPricingPhaseList();
          if(PLAN_A_CATALOG && ph.size()!==1) continue;
          var first=Java.cast(ph.get(0), PP);
          var micros=String(first.getPriceAmountMicros());
          var period=String(first.getBillingPeriod());
          if(PLAN_A_CATALOG){
            if(period==="P1M" && Number(micros)>0){
              var offerId=o.getOfferId();
              S({ev:"offer", product:pid, id:offerId===null ? "" : String(offerId),
                 micros:micros, period:period, base_plan:String(o.getBasePlanId()),
                 currency:String(first.getPriceCurrencyCode())});
            }
            continue;
          }
          var oid=String(o.getOfferId());
          S({ev:"offer", product:pid, id:oid, micros:micros, period:period});
        }
      }
      if(PLAN_A_CATALOG){ S({ev:"plan_a_catalog_done"}); return; }
      S({ev:"list_only"});
    }}});
  var arr=Java.use("java.util.ArrayList").$new();
  for(var k=0;k<PRODUCTS.length;k++){
    arr.add(Prod.newBuilder().setProductId(PRODUCTS[k]).setProductType("subs").build());
  }
  L(dexLoader);
  clientRef.queryProductDetailsAsync(Params.newBuilder().setProductList(arr).build(), PL.$new());
  S({ev:"query_sent"});
 }catch(e){ S({ev:"query_err", m:String(e).slice(0,200)}); }
}
var __tries=0;
var iv=setInterval(function(){
  try{
    L(null);
    var a=Java.use("android.app.ActivityThread").currentApplication();
    __tries++;
    if(a || __tries>10){ clearInterval(iv); S({ev:"boot_start", app:!!a, tries:__tries}); boot(); }
  }catch(e){
    __tries++;
    if(__tries>10){ clearInterval(iv); S({ev:"boot_force", m:String(e).slice(0,120)}); try{ boot(); }catch(e2){ S({ev:"boot_fail", m:String(e2).slice(0,160)}); } }
  }
},400);

