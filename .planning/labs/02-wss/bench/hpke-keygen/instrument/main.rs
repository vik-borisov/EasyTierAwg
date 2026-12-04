use std::io::Read;
use std::sync::{Mutex,atomic::{AtomicBool,AtomicUsize,Ordering}};
use aws_lc_rs::agreement::{PrivateKey,X25519};
use zeroize::Zeroize;
#[path="native-clock.rs"] mod clock;
use clock::Snapshot;

const ZERO:Snapshot=Snapshot {pid:0,mono_before_ns:0,cpu_ns:0,mono_after_ns:0,tid_before:0,tid_after:0,error_mask:0,mono_before_errno:0,cpu_errno:0,mono_after_errno:0};
#[derive(Clone,Copy)]
struct RngRecord {calls:u32,len:usize,result:i32,start:Snapshot,end:Snapshot}
const EMPTY:RngRecord=RngRecord {calls:0,len:0,result:0,start:ZERO,end:ZERO};
static ENABLED:AtomicBool=AtomicBool::new(false);
static ACTIVE:AtomicUsize=AtomicUsize::new(usize::MAX);
static HOOK_ERROR:AtomicBool=AtomicBool::new(false);
static RECORDS:Mutex<[RngRecord;8]>=Mutex::new([EMPTY;8]);

#[no_mangle]
pub extern "C" fn easytier_lab_rand_enabled()->i32 {i32::from(ENABLED.load(Ordering::Relaxed))}
#[no_mangle]
pub extern "C" fn easytier_lab_rand_begin(len:usize) {
    let start=clock::snapshot();let index=ACTIVE.load(Ordering::Relaxed);
    if index>=8 {HOOK_ERROR.store(true,Ordering::Relaxed);return;}
    let mut records=RECORDS.lock().unwrap();let row=&mut records[index];
    row.calls+=1;if row.calls!=1 {HOOK_ERROR.store(true,Ordering::Relaxed);}
    row.len=len;row.start=start;
}
#[no_mangle]
pub extern "C" fn easytier_lab_rand_end(result:i32) {
    let end=clock::snapshot();let index=ACTIVE.load(Ordering::Relaxed);
    if index>=8 {HOOK_ERROR.store(true,Ordering::Relaxed);return;}
    let mut records=RECORDS.lock().unwrap();records[index].result=result;records[index].end=end;
}

fn main() {
    let args:Vec<String>=std::env::args().skip(1).collect();
    let mut mode=None;let mut probe=None;let mut slot=None;let mut wait=false;let mut i=0;
    while i<args.len() {
        match args[i].as_str() {
            "--wait-stdin"=>{wait=true;i+=1;},
            "--mode"|"--probe"|"--slot-id" if i+1<args.len()=> {
                let value=args[i+1].clone();
                match args[i].as_str(){"--mode"=>mode=Some(value),"--probe"=>probe=Some(value),_=>slot=Some(value)}
                i+=2;
            },
            _=>{eprintln!("invalid arguments");std::process::exit(64);}
        }
    }
    let mode=mode.unwrap_or_default();let probe=probe.unwrap_or_default();let slot=slot.unwrap_or_default();
    if !matches!(mode.as_str(),"K"|"R") || !matches!(probe.as_str(),"off"|"on") || slot.is_empty() || slot.len()>128
        || !slot.bytes().all(|c|c.is_ascii_alphanumeric() || b"._:-".contains(&c)) {
        eprintln!("expected --mode K|R --probe off|on --slot-id ASCII [--wait-stdin]");std::process::exit(64);
    }
    // Only argument parsing, record allocation and native clocks precede t0.
    // No crypto API, RNG query or generation warmup occurs here.
    *RECORDS.lock().unwrap()=[EMPTY;8];
    let identity=clock::snapshot();
    if wait {let mut byte=[0u8;1];if std::io::stdin().read_exact(&mut byte).is_err(){std::process::exit(65);}}
    ENABLED.store(probe=="on",Ordering::Relaxed);
    let mut rows:Vec<(Snapshot,Snapshot,bool)>=Vec::with_capacity(8);
    let mut scratch=[0u8;32];
    let t0=clock::snapshot();
    let control_start=clock::snapshot();
    let control_ok=if mode=="R" {aws_lc_rs::rand::fill(&mut scratch).is_ok()} else {true};
    let control_end=clock::snapshot();
    // The full t0..t1 includes standard zeroization of the R scratch buffer.
    scratch.zeroize();
    let mut t1=ZERO;
    if control_ok {
        for index in 0..8 {
            ACTIVE.store(index,Ordering::Relaxed);
            let start=clock::snapshot();
            let result=PrivateKey::generate(&X25519);
            let end=clock::snapshot();
            if index==0 {t1=end;}
            ACTIVE.store(usize::MAX,Ordering::Relaxed);
            let success=result.is_ok();
            drop(result); // Destroy every fresh key through the original owning type.
            rows.push((start,end,success));
            if !success {break;}
        }
    }
    ENABLED.store(false,Ordering::Relaxed);
    let records=*RECORDS.lock().unwrap();
    let complete=control_ok && rows.len()==8 && rows.iter().all(|r|r.2) && !HOOK_ERROR.load(Ordering::Relaxed);
    let error=if complete {"null"}else{"\"incomplete_or_hook_error\""};
    let pid=identity.pid;let tid=identity.tid_before;let start_gate=if wait{"stdin"}else{"none"};
    let kind=if mode=="R"{"rand_fill"}else{"noop"};let len=if mode=="R"{32}else{0};
    print!("{{\"schema\":1,\"slot_id\":\"{slot}\",\"mode\":\"{mode}\",\"probe\":\"{probe}\",\"pid\":{pid},\"tid\":{tid},\"start_gate\":\"{start_gate}\",\"startup_boundary\":\"post_exec_main_no_crypto_before_t0;pre_main_unobserved\",\"t0\":{},\"t1\":{},\"control\":{{\"kind\":\"{kind}\",\"len\":{len},\"success\":{control_ok},\"start\":{},\"end\":{}}},\"keygen\":[",clock::json(&t0),clock::json(&t1),clock::json(&control_start),clock::json(&control_end));
    for (index,(start,end,success)) in rows.iter().enumerate() {
        if index>0 {print!(",");}let number=index+1;
        print!("{{\"index\":{number},\"success\":{success},\"start\":{},\"end\":{},\"rng\":",clock::json(start),clock::json(end));
        if probe=="on" && records[index].calls>0 {
            let r=records[index];
            print!("{{\"calls\":{},\"len\":{},\"result\":{},\"start\":{},\"end\":{}}}",r.calls,r.len,r.result,clock::json(&r.start),clock::json(&r.end));
        }else{print!("null");}
        print!("}}");
    }
    println!("],\"complete\":{complete},\"error\":{error}}}");
    if !complete {std::process::exit(2);}
}
