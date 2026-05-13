import os, psutil, sys, jwt, pickle, json, binascii, urllib3, xKEys, base64, re, socket, asyncio, secrets
from datetime import datetime, timezone
from protobuf_decoder.protobuf_decoder import Parser
from quart import Quart, request, jsonify, render_template_string, redirect, session, make_response, render_template
import aiohttp
import ssl
from byte import *
try:
    from google.cloud import firestore
    import google.oauth2.service_account as sa
except ImportError:
    firestore = None

try:
    from pymongo import MongoClient
except ImportError:
    MongoClient = None

# Google OAuth & Admin Config
GOOGLE_CLIENT_ID = os.environ.get('GOOGLE_CLIENT_ID', '765938806916-qhmjk726vsvikrk0pnp06ivm5u5c7hmv.apps.googleusercontent.com')
ADMIN_EMAIL = os.environ.get('ADMIN_EMAIL', 'xex4569020@gmail.com').lower()

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)  

BASE_DIR = os.environ.get('DATA_DIR', os.path.dirname(os.path.abspath(__file__)))
USER_DATA_FILE = os.path.join(BASE_DIR, 'user.json')
USER_DB_LOADED = False # Safety flag

# Simple file logging
def log(msg):
    timestamp = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
    formatted_msg = f"[{timestamp}] {msg}"
    sys.stdout.write(formatted_msg + "\n")
    sys.stdout.flush()
    try:
        with open("bot.log", "a", encoding="utf-8") as f:
            f.write(formatted_msg + "\n")
    except:
        pass

# Firestore Initialization
db = None
if firestore:
    firestore_json = os.environ.get('FIRESTORE_JSON')
    if firestore_json:
        try:
            creds_info = json.loads(firestore_json)
            creds = sa.Credentials.from_service_account_info(creds_info)
            db = firestore.Client(credentials=creds)
            log("🔥 Firestore initialized successfully from FIRESTORE_JSON.")
        except Exception as e:
            log(f"⚠️ Failed to initialize Firestore from environment: {e}")
    elif os.environ.get('GOOGLE_APPLICATION_CREDENTIALS'):
        try:
            db = firestore.Client()
            log("🔥 Firestore initialized successfully from GOOGLE_APPLICATION_CREDENTIALS.")
        except Exception as e:
            log(f"⚠️ Failed to initialize Firestore from credentials file: {e}")

# MongoDB Initialization (can be used for Firestore MongoDB API)
mongo_client = None
mongo_db = None
USER_MONGO_URI = "mongodb://hukex:Vw-1yJZQnxZOY43Mx55YQv1p_k5jxsT37_MrwOPgvJeJU_QI@e1ca569e-f924-4120-a70c-657d36b4d459.nam5.firestore.goog:443/ff-bot-hukex-db?loadBalanced=true&tls=true&authMechanism=SCRAM-SHA-256&retryWrites=false"
mongo_uri = os.environ.get('MONGO_URI', USER_MONGO_URI)
if MongoClient and mongo_uri:
    try:
        mongo_client = MongoClient(mongo_uri)
        # Extract DB name from URI or use default
        db_name = mongo_uri.split('/')[-1].split('?')[0] or 'ff-bot-hukex'
        mongo_db = mongo_client[db_name]
        log(f"🍃 MongoDB initialized successfully (DB: {db_name}).")
    except Exception as e:
        log(f"⚠️ Failed to initialize MongoDB: {e}")

# Global variables - All locks converted to asyncio.Lock
connected_clients = {}
connected_clients_lock = asyncio.Lock()
login_semaphore = asyncio.Semaphore(2) # Limit concurrent logins
active_spam_targets = {}
active_spam_lock = asyncio.Lock()

# 24/7 Monitoring variables
connection_health = {}
connection_health_lock = asyncio.Lock()
performance_metrics = {
    'memory_usage': 0,
    'cpu_usage': 0,
    'active_connections': 0,
    'total_spam_sent': 0,
    'errors_count': 0
}
metrics_lock = asyncio.Lock()
auto_spam_watchers = {}
auto_spam_lock = asyncio.Lock()

# Spam rotation lock
spam_rotation_lock = asyncio.Lock()

# ==================== ADVANCED TARGET MANAGER ====================

class TargetManager:
    """Progressive account rotation dispatch manager for multi-target system"""
    
    def __init__(self):
        self.targets = {}  # target_id -> TargetWorker
        self.target_lock = asyncio.Lock()
        self.account_rotation_tracker = {}  # account_id -> last_used_timestamp
        self.rotation_lock = asyncio.Lock()
        self.recently_used_accounts = []  # List of recently used account IDs (circular buffer)
        self.max_recent_accounts = 5  # How many accounts to skip in rotation
        self.recent_lock = asyncio.Lock()
        self.rotation_tracker_cleanup_interval = 3600  # Clean up old entries every hour
        self.last_cleanup_time = asyncio.get_event_loop().time()
        self.TARGETS_DATA_FILE = os.path.join(BASE_DIR, 'targets.json')

    async def save_targets(self):
        """Save active targets to persistence storage"""
        targets_to_save = []
        async with self.target_lock:
            for tid, worker in self.targets.items():
                stats = await worker.get_stats()
                targets_to_save.append({
                    'target_id': stats['target_id'],
                    'duration_minutes': stats['duration_minutes'],
                    'added_by': stats['added_by'],
                    'start_time': stats['start_time'],
                    'paused_elapsed': stats['paused_elapsed'] if 'paused_elapsed' in stats else worker.paused_elapsed,
                    'paused': stats['paused']
                })

        data = {'targets': targets_to_save}

        # Save to MongoDB if available
        if mongo_db is not None:
            try:
                mongo_db.settings.replace_one({'_id': 'active_targets'}, data, upsert=True)
            except Exception as e:
                log(f"⚠️ Error saving targets to MongoDB: {e}")

        # Save to Firestore if available
        if db is not None:
            try:
                db.collection('settings').document('active_targets').set(data)
            except Exception as e:
                log(f"⚠️ Error saving targets to Firestore: {e}")

        # Always save locally as backup
        try:
            with open(self.TARGETS_DATA_FILE, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=4)
        except Exception as e:
            log(f"⚠️ Error saving local targets backup: {e}")

    async def load_targets(self):
        """Load and recover targets from persistence storage"""
        data = None
        
        # 1. Try MongoDB
        if mongo_db is not None:
            try:
                doc = mongo_db.settings.find_one({'_id': 'active_targets'})
                if doc: data = doc
            except: pass

        # 2. Try Firestore
        if not data and db is not None:
            try:
                doc_ref = db.collection('settings').document('active_targets')
                doc = doc_ref.get()
                if doc.exists: data = doc.to_dict()
            except: pass

        # 3. Try Local
        if not data and os.path.exists(self.TARGETS_DATA_FILE):
            try:
                with open(self.TARGETS_DATA_FILE, 'r', encoding='utf-8') as f:
                    data = json.load(f)
            except: pass

        if not data or 'targets' not in data:
            log("ℹ️ No saved targets found to recover.")
            return

        now = datetime.now(timezone.utc)
        recovered_count = 0

        for t in data['targets']:
            try:
                target_id = t['target_id']
                duration_minutes = t['duration_minutes']
                added_by = t['added_by']
                start_time = datetime.fromisoformat(t['start_time'])
                paused_elapsed = t.get('paused_elapsed', 0)
                is_paused = t.get('paused', False)

                # Calculate total elapsed time
                elapsed_total_seconds = (now - start_time).total_seconds()
                
                if duration_minutes is None:
                    # Unlimited duration, always recover
                    await self.add_target(target_id, None, added_by)
                    if is_paused: await self.pause_target(target_id)
                    recovered_count += 1
                else:
                    # Check if duration still remains
                    remaining_seconds = (duration_minutes * 60) - (elapsed_total_seconds + paused_elapsed)
                    if remaining_seconds > 0:
                        # Recover with adjusted duration
                        adjusted_duration = int(remaining_seconds / 60)
                        if adjusted_duration < 1: adjusted_duration = 1 # Minimum 1 min
                        
                        await self.add_target(target_id, adjusted_duration, added_by, mode='set')
                        if is_paused: await self.pause_target(target_id)
                        recovered_count += 1
                    else:
                        log(f"⏰ Saved target {target_id} has already expired.")
            except Exception as e:
                log(f"⚠️ Error recovering target {t.get('target_id')}: {e}")

        if recovered_count > 0:
            log(f"♻️ Successfully recovered {recovered_count} targets.")
        
    async def add_target(self, target_id: str, duration_minutes: int = None, 
                         added_by: str = 'system', client_limits: dict = None,
                         mode: str = 'add') -> dict:
        """Add a new target or update existing target's duration.
        mode='add' will add to existing duration.
        mode='set' will overwrite existing duration.
        """
        async with self.target_lock:
            if target_id in self.targets:
                # Additive/Subtractive logic
                worker = self.targets[target_id]
                if duration_minutes is None:
                    # Explicit None means set to Unlimited
                    worker.duration_minutes = None
                    msg = f"Target {target_id} updated to UNLIMITED duration"
                else:
                    if mode == 'set' or worker.duration_minutes is None:
                        # If setting absolute or was unlimited, it starts counting from NOW
                        worker.duration_minutes = duration_minutes
                        worker.start_time = datetime.now(timezone.utc)
                        msg = f"Target {target_id} set to {duration_minutes} min duration"
                    else:
                        # Standard additive/subtractive
                        worker.duration_minutes += duration_minutes
                        msg = f"Target {target_id} duration updated by {duration_minutes} min (Total: {worker.duration_minutes} min)"
                
                # Check if it should be stopped (if new duration <= 0 and not unlimited)
                if worker.duration_minutes is not None and worker.duration_minutes <= 0:
                    log(f"⏰ Target {target_id} duration exhausted by update ({worker.duration_minutes} min)")
                    worker._stop_event.set()
                
                log(f"✏️ TARGET UPDATED: {target_id} (by {added_by}): {msg}")
            
                # Restart if inactive
                if not worker.active:
                    worker.active = True
                    worker._stop_event.clear()
                    if worker.duration_minutes and worker.duration_minutes > 0:
                       worker.start_time = datetime.now(timezone.utc)
                    
                    asyncio.create_task(worker.run_rotation(self))
                    log(f"♻️ TARGET RESTARTED: {target_id}")

                asyncio.create_task(self.save_targets())
                return {
                    "status": "success", 
                    "message": msg,
                    "target_id": target_id,
                    "duration": worker.duration_minutes
                }
            
            # Create target worker with rotation settings
            worker = TargetWorker(target_id, duration_minutes, added_by, client_limits)
            self.targets[target_id] = worker
            
            # Start independent rotation worker loop
            asyncio.create_task(worker.run_rotation(self))
            
            log(f"🎯 TARGET ADDED/RESTARTED: {target_id} (by {added_by})")
            log(f"📊 Active targets: {len(self.targets)}")
            
            asyncio.create_task(self.save_targets())
            return {
                "status": "success", 
                "message": f"Target {target_id} started with progressive rotation",
                "target_id": target_id,
                "duration": duration_minutes
            }
    
    async def remove_target(self, target_id: str, removed_by: str = 'system') -> dict:
        """Remove a target and stop its worker"""
        async with self.target_lock:
            if target_id not in self.targets:
                return {"status": "error", "message": f"Target {target_id} not found"}
            
            worker = self.targets[target_id]
            await worker.stop()
            del self.targets[target_id]
            
            log(f"🛑 TARGET REMOVED: {target_id} (by {removed_by})")
            log(f"📊 Active targets: {len(self.targets)}")
            
            asyncio.create_task(self.save_targets())
            return {"status": "success", "message": f"Target {target_id} removed"}
    
    async def get_active_targets(self) -> list:
        """Get list of active target IDs"""
        async with self.target_lock:
            return list(self.targets.keys())
    
    async def get_target_info(self, target_id: str) -> dict:
        """Get detailed info about a target"""
        async with self.target_lock:
            if target_id not in self.targets:
                return None
            return await self.targets[target_id].get_stats()

    async def update_target_duration(self, target_id: str, minutes: int = None) -> dict:
        """Directly update a target's duration (additive if sign exists, otherwise can be additive)"""
        # For simplicity, we'll reuse the add_target logic which is now additive
        return await self.add_target(target_id, minutes)

    async def pause_target(self, target_id: str) -> dict:
        """Pause a running target without stopping or resetting its timer"""
        async with self.target_lock:
            if target_id not in self.targets:
                return {"status": "error", "message": f"Target {target_id} not found"}
            worker = self.targets[target_id]
            if worker.paused:
                return {"status": "error", "message": f"Target {target_id} is already paused"}
            worker.paused = True
            worker.pause_start_time = datetime.now(timezone.utc)
            worker._pause_event.clear()  # block the loop
            log(f"⏸️ TARGET PAUSED: {target_id}")
            asyncio.create_task(self.save_targets())
            return {"status": "success", "message": f"Target {target_id} paused"}

    async def resume_target(self, target_id: str) -> dict:
        """Resume a paused target"""
        async with self.target_lock:
            if target_id not in self.targets:
                return {"status": "error", "message": f"Target {target_id} not found"}
            worker = self.targets[target_id]
            if not worker.paused:
                return {"status": "error", "message": f"Target {target_id} is not paused"}
            # Accumulate elapsed before resuming
            if worker.pause_start_time:
                worker.paused_elapsed += (datetime.now(timezone.utc) - worker.pause_start_time).total_seconds()
            worker.paused = False
            worker.pause_start_time = None
            worker.start_time = datetime.now(timezone.utc)  # reset so future elapsed calc is from now
            worker._pause_event.set()  # unblock the loop
            log(f"▶️ TARGET RESUMED: {target_id}")
            asyncio.create_task(self.save_targets())
            return {"status": "success", "message": f"Target {target_id} resumed"}
    
    async def update_account_rotation(self, account_id: str):
        """Update last used timestamp and add to recently used list"""
        current_time = asyncio.get_event_loop().time()
        
        async with self.rotation_lock:
            self.account_rotation_tracker[account_id] = current_time
            
            # Periodic cleanup of old rotation tracker entries (older than 2 hours)
            if current_time - self.last_cleanup_time > self.rotation_tracker_cleanup_interval:
                cutoff_time = current_time - 7200  # 2 hours ago
                old_entries = [acc_id for acc_id, timestamp in self.account_rotation_tracker.items() if timestamp < cutoff_time]
                for acc_id in old_entries:
                    del self.account_rotation_tracker[acc_id]
                self.last_cleanup_time = current_time
                if old_entries:
                    log(f"🧹 Cleaned up {len(old_entries)} old rotation tracker entries")
        
        async with self.recent_lock:
            # Add to recently used (circular buffer behavior)
            if account_id in self.recently_used_accounts:
                self.recently_used_accounts.remove(account_id)
            self.recently_used_accounts.append(account_id)
            # Keep only last N accounts
            if len(self.recently_used_accounts) > self.max_recent_accounts:
                self.recently_used_accounts.pop(0)
    
    async def get_next_available_account(self, healthy_accounts: list, exclude_recent: bool = True) -> tuple:
        """Get next available account with rotation logic - avoiding recently used"""
        async with self.recent_lock:
            recent_list = list(self.recently_used_accounts)
        
        async with self.rotation_lock:
            # Filter out recently used accounts if there are enough alternatives
            available = []
            for account_id, client in healthy_accounts:
                if exclude_recent and account_id in recent_list:
                    continue
                available.append((account_id, client))
            
            # If no non-recent accounts available, reset and use all
            if not available and healthy_accounts:
                log(f"🔄 All accounts recently used - resetting rotation")
                available = healthy_accounts
                async with self.recent_lock:
                    self.recently_used_accounts.clear()
            
            if not available:
                return None
            
            # Sort by last used timestamp (oldest first)
            sorted_accounts = sorted(
                available,
                key=lambda acc: self.account_rotation_tracker.get(acc[0], 0)
            )
            
            return sorted_accounts[0] if sorted_accounts else None
    
    async def _get_healthy_accounts(self) -> list:
        """Get list of healthy connected accounts"""
        healthy = []
        skipped = []
        
        async with connected_clients_lock:
            for account_id, client in connected_clients.items():
                # Check connection health
                async with connection_health_lock:
                    health = connection_health.get(account_id, {})
                    error_count = health.get('errors', 0)
                    last_check = health.get('last_check', 0)
                    
                # Skip if too many errors
                if error_count > 15: # Increased threshold but we still skip
                    skipped.append((account_id, "too many errors"))
                    continue
                
                # Check writer availability
                writer = getattr(client, 'CliEnts2_writer', None)
                if not writer:
                    skipped.append((account_id, "no writer"))
                    continue
                
                if not (hasattr(client, 'key') and client.key):
                    skipped.append((account_id, "no key"))
                    continue

                # Basic writer status check if possible
                try:
                    if writer.is_closing():
                        skipped.append((account_id, "writer closing"))
                        continue
                except: pass
                    
                healthy.append((account_id, client))
        
        return healthy, skipped
    
    async def send_batch_from_account(self, account_id: str, client, target_id: str, 
                                       batch_size: int = 10, interval: float = 0.2) -> dict:
        """Send a batch of requests from a single account with interval between each"""
        sent = 0
        failed_reason = None
        
        try:
            # Open room first
            try:
                client.CliEnts2_writer.write(openroom(client.key, client.iv))
                await client.CliEnts2_writer.drain()
                await asyncio.sleep(0.1)  # Small delay after openroom
            except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError, OSError) as e:
                # Mark writer as None to trigger reconnection and skip in rotation
                client.CliEnts2_writer = None
                async with metrics_lock:
                    performance_metrics['errors_count'] += 1
                return {"success": False, "sent": 0, "reason": f"openroom failed: {type(e).__name__}"}
            
            # Send batch with interval
            for i in range(batch_size):
                try:
                    client.CliEnts2_writer.write(spmroom(client.key, client.iv, target_id))
                    await client.CliEnts2_writer.drain()
                    sent += 1
                    
                    # Interval between sends (except after last one)
                    if i < batch_size - 1:
                        await asyncio.sleep(interval)
                        
                except (BrokenPipeError, ConnectionResetError, OSError) as e:
                    client.CliEnts2_writer = None # Connection lost during batch
                    failed_reason = f"connection error on send {i+1}: {type(e).__name__}"
                    async with metrics_lock:
                        performance_metrics['errors_count'] += 1
                    break
                except Exception as e:
                    failed_reason = f"error on send {i+1}: {str(e)[:50]}"
                    break
            
            # Update metrics
            if sent > 0:
                async with metrics_lock:
                    performance_metrics['total_spam_sent'] += sent
                    
            return {
                "success": sent > 0,
                "sent": sent,
                "reason": failed_reason if sent == 0 else None
            }
            
        except Exception as e:
            return {"success": False, "sent": 0, "reason": f"batch error: {str(e)[:50]}"}
    
    async def get_system_stats(self) -> dict:
        """Get comprehensive system statistics"""
        async with self.target_lock:
            target_stats = []
            total_dispatches = 0
            
            for target_id, worker in self.targets.items():
                stats = await worker.get_stats()
                target_stats.append(stats)
                total_dispatches += stats.get('total_dispatches', 0)
            
            healthy_accounts, skipped_accounts = await self._get_healthy_accounts()
            
            async with self.recent_lock:
                recent_count = len(self.recently_used_accounts)
            
            return {
                "active_targets": len(self.targets),
                "target_details": target_stats,
                "healthy_accounts": len(healthy_accounts),
                "skipped_accounts": len(skipped_accounts),
                "recently_used": recent_count,
                "total_dispatches": total_dispatches,
                "account_rotation_tracker": len(self.account_rotation_tracker)
            }


class TargetWorker:
    """Independent rotation worker for a single target - progressive account rotation"""
    
    BATCH_SIZE = 10  # Requests per account batch
    BATCH_INTERVAL = 0.2  # Seconds between each request in batch
    ROTATION_DELAY = 0  # Seconds after completing a batch before rotating (0 = immediate)
    CHECK_DURATION_INTERVAL = 10  # Check duration every N batches
    
    def __init__(self, target_id: str, duration_minutes: int = None, 
                 added_by: str = 'system', client_limits: dict = None):
        self.target_id = target_id
        self.duration_minutes = duration_minutes
        self.added_by = added_by
        self.client_limits = client_limits or {}
        self.start_time = datetime.now(timezone.utc)
        self.active = True
        self.paused = False
        self.paused_elapsed = 0  # seconds of elapsed time accumulated before pauses
        self.pause_start_time = None  # when the current pause began
        self.total_batches = 0
        self.successful_batches = 0
        self.failed_batches = 0
        self.total_packets = 0
        self.current_account = None
        self.accounts_used_in_rotation = []  # Track all accounts used (limited to last 50)
        self.accounts_used_set = set()  # Set for O(1) lookups
        self.max_accounts_tracked = 50  # Limit to prevent unbounded growth
        self.last_batch_time = None
        self.skipped_accounts = []  # Track skipped/disconnected accounts (limited to last 50)
        self.skipped_accounts_set = set()  # Set for O(1) lookups
        self.max_skipped_tracked = 50  # Limit to prevent unbounded growth
        self.lock = asyncio.Lock()
        self._stop_event = asyncio.Event()
        self._pause_event = asyncio.Event()  # Set = running, Clear = paused
        self._pause_event.set()  # start unpaused
        
    async def run_rotation(self, manager: TargetManager):
        """Progressive rotation worker - one account at a time with batch sending"""
        log(f"▶️ ROTATION WORKER STARTED for target: {self.target_id}")
        log(f"📋 Config: batch_size={self.BATCH_SIZE}, interval={self.BATCH_INTERVAL}s, rotation_delay={self.ROTATION_DELAY}s")
        
        batch_counter = 0
        
        while not self._stop_event.is_set():
            # If paused, wait until unpaused
            if not self._pause_event.is_set():
                await asyncio.sleep(0.5)
                continue
            try:
                # Check duration periodically
                batch_counter += 1
                if self.duration_minutes and batch_counter % self.CHECK_DURATION_INTERVAL == 0:
                    # Use paused_elapsed to correctly track real running time
                    running_seconds = self.paused_elapsed + (datetime.now(timezone.utc) - self.start_time).total_seconds()
                    if running_seconds >= self.duration_minutes * 60:
                        log(f"⏰ Target {self.target_id} duration expired ({self.duration_minutes} min)")
                        break
                
                # Get healthy accounts
                healthy_accounts, skipped = await manager._get_healthy_accounts()
                
                if skipped:
                    async with self.lock:
                        for acc_id, reason in skipped:
                            if acc_id not in self.skipped_accounts_set:
                                self.skipped_accounts.append((acc_id, reason))
                                self.skipped_accounts_set.add(acc_id)
                                # Limit size to prevent unbounded growth
                                if len(self.skipped_accounts) > self.max_skipped_tracked:
                                    removed = self.skipped_accounts.pop(0)
                                    self.skipped_accounts_set.discard(removed[0])
                                log(f"⚠️ Target {self.target_id}: Skipped account {acc_id} ({reason})")
                
                if not healthy_accounts:
                    log(f"❌ Target {self.target_id}: No healthy accounts available, waiting...")
                    await asyncio.sleep(2.0)
                    continue
                
                # Select next account with rotation (avoid recently used)
                account = await manager.get_next_available_account(healthy_accounts, exclude_recent=True)
                
                if not account:
                    # If no non-recent accounts, use any available
                    account = random.choice(healthy_accounts)
                    log(f"🔄 Target {self.target_id}: All accounts recently used, selecting randomly")
                
                account_id, client = account
                
                async with self.lock:
                    self.current_account = account_id
                    if account_id not in self.accounts_used_set:
                        self.accounts_used_in_rotation.append(account_id)
                        self.accounts_used_set.add(account_id)
                        # Limit size to prevent unbounded growth
                        if len(self.accounts_used_in_rotation) > self.max_accounts_tracked:
                            removed = self.accounts_used_in_rotation.pop(0)
                            self.accounts_used_set.discard(removed)
                
                log(f"🎯 Target {self.target_id}: Selected account {account_id} "
                    f"(rotation #{len(self.accounts_used_in_rotation)})")
                
                # Send batch from this account
                result = await manager.send_batch_from_account(
                    account_id, client, self.target_id, 
                    batch_size=self.BATCH_SIZE, 
                    interval=self.BATCH_INTERVAL
                )
                
                # Update stats
                async with self.lock:
                    self.total_batches += 1
                    self.last_batch_time = datetime.now(timezone.utc)
                    
                    if result.get('success'):
                        self.successful_batches += 1
                        self.total_packets += result.get('sent', 0)
                        # Update rotation tracker on success
                        await manager.update_account_rotation(account_id)
                    else:
                        self.failed_batches += 1
                        fail_reason = result.get('reason', 'unknown')
                        log(f"❌ Target {self.target_id}: Account {account_id} batch failed - {fail_reason}")
                
                # Log batch completion
                sent_count = result.get('sent', 0)
                status_icon = "✅" if result.get('success') else "❌"
                log(f"{status_icon} Target {self.target_id}: Account {account_id} completed batch "
                    f"({sent_count}/{self.BATCH_SIZE} packets)")
                
                # Periodic stats log
                if self.total_batches % 5 == 0:
                    healthy_count = len(healthy_accounts)
                    skipped_count = len(self.skipped_accounts)
                    used_count = len(self.accounts_used_in_rotation)
                    log(f"📊 Target {self.target_id}: {self.total_packets} total packets sent, "
                        f"{self.successful_batches}/{self.total_batches} successful batches, "
                        f"{healthy_count} healthy accounts, {skipped_count} skipped, {used_count} unique used")
                
                # Rotation delay - wait before switching to next account
                if not self._stop_event.is_set():
                    await asyncio.sleep(self.ROTATION_DELAY)
                    
            except asyncio.CancelledError:
                log(f"🛑 Target {self.target_id}: Worker cancelled")
                break
            except Exception as e:
                log(f"⚠️ Target {self.target_id}: Rotation error - {e}")
                await asyncio.sleep(1.0)
        
        # Final stats
        async with self.lock:
            log(f"⏹️ ROTATION WORKER STOPPED for target: {self.target_id} | "
                f"Total: {self.total_packets} packets, {self.successful_batches} successful batches, "
                f"{len(self.accounts_used_in_rotation)} unique accounts used")
        
        self.active = False
    
    async def stop(self):
        """Stop this worker gracefully"""
        log(f"🛑 Stopping rotation worker for target: {self.target_id}")
        self.active = False
        self._stop_event.set()
    
    async def get_stats(self) -> dict:
        """Get worker statistics"""
        async with self.lock:
            # Calculate total running seconds (excluding paused time)
            if self.paused and self.pause_start_time:
                running_seconds = self.paused_elapsed
            else:
                running_seconds = self.paused_elapsed + (datetime.now(timezone.utc) - self.start_time).total_seconds()
            return {
                "target_id": self.target_id,
                "active": self.active,
                "paused": self.paused,
                "added_by": self.added_by,
                "start_time": self.start_time.isoformat(),
                "start_timestamp": int(self.start_time.timestamp()),
                "duration_minutes": self.duration_minutes,
                "running_seconds": int(running_seconds),
                "total_batches": self.total_batches,
                "successful_batches": self.successful_batches,
                "failed_batches": self.failed_batches,
                "total_packets": self.total_packets,
                "current_account": self.current_account,
                "unique_accounts_used": len(self.accounts_used_set),
                "accounts_used_list": self.accounts_used_in_rotation[-10:],  # Last 10
                "skipped_accounts": len(self.skipped_accounts_set),
                "last_batch": self.last_batch_time.isoformat() if self.last_batch_time else None,
                "last_batch_timestamp": int(self.last_batch_time.timestamp()) if self.last_batch_time else None
            }


# Global target manager instance
target_manager = TargetManager()

# ==================== USER MANAGEMENT ====================
banned_users = set()        # set of banned Google email addresses
approved_users = set()      # set of approved Google email addresses
pending_approvals = {}      # email -> {name, picture, time}
user_messages = {}          # email -> customized message from admin
logged_in_users = {}        # email -> {name, picture, last_seen (ISO str)}

def is_user_admin(email):
    """Check if a user has admin privileges"""
    if not email: return False
    email = email.lower()
    if email == ADMIN_EMAIL: return True
    user_info = approved_users.get(email, {})
    return user_info.get('role') == 'ADMIN'

def load_user_data():
    global banned_users, approved_users, pending_approvals, user_messages, logged_in_users, USER_DB_LOADED
    
    # 1. Try MongoDB first (if configured)
    if mongo_db is not None:
        try:
            doc = mongo_db.settings.find_one({'_id': 'user_data'})
            if doc:
                banned_users = set(doc.get('banned', []))
                approved_users = doc.get('approved', {})
                pending_approvals = doc.get('pending', {})
                user_messages = doc.get('messages', {})
                logged_in_users = doc.get('logged_in', {})
                log("🍃 User data loaded successfully from Cloud MongoDB.")
                USER_DB_LOADED = True
                return
            else:
                log("ℹ️ No user data found in MongoDB collection 'settings'.")
        except Exception as e:
            log(f"⚠️ Error loading from MongoDB: {e}")

    # 2. Try Firestore next
    if db is not None:
        try:
            doc_ref = db.collection('settings').document('user_data')
            doc = doc_ref.get()
            if doc.exists:
                d = doc.to_dict()
                banned_users = set(d.get('banned', []))
                approved_users = d.get('approved', {})
                pending_approvals = d.get('pending', {})
                user_messages = d.get('messages', {})
                logged_in_users = d.get('logged_in', {})
                log("🔥 User data loaded successfully from Cloud Firestore.")
                USER_DB_LOADED = True
                return
            else:
                log("ℹ️ No user data found in Firestore collection 'settings/user_data'.")
        except Exception as e:
            log(f"⚠️ Error loading from Firestore: {e}")

    # 3. Local Fallback
    try:
        if os.path.exists(USER_DATA_FILE):
            with open(USER_DATA_FILE, 'r', encoding='utf-8') as f:
                d = json.load(f)
                banned_users = set(d.get('banned', []))
                
                old_approvals = d.get('approved', {})
                if isinstance(old_approvals, list):
                    approved_users = {email: {
                        'access_expiry': None,
                        'max_concurrent_targets': None,
                        'max_targets_per_day': None,
                        'max_duration_per_target': None,
                        'daily_usage': {'date': '', 'count': 0}
                    } for email in old_approvals}
                else:
                    approved_users = old_approvals
                    
                pending_approvals = d.get('pending', {})
                user_messages = d.get('messages', {})
                logged_in_users = d.get('logged_in', {})
            log(f"💾 User database loaded successfully from local {USER_DATA_FILE}")
            USER_DB_LOADED = True
        else:
            log(f"ℹ️ No local user database found at {USER_DATA_FILE}. Starting fresh.")
            USER_DB_LOADED = True
    except Exception as e:
        log(f"⚠️ Error loading local user data: {e}")

def save_user_data():
    if not USER_DB_LOADED:
        log("⚠️ CRITICAL: Skipping save_user_data() to prevent potential data loss (database not loaded).")
        return
        
    data = {
        'banned': list(banned_users),
        'approved': approved_users,
        'pending': pending_approvals,
        'messages': user_messages,
        'logged_in': logged_in_users
    }

    # 1. Save to MongoDB if available
    if mongo_db is not None:
        try:
            mongo_db.settings.replace_one({'_id': 'user_data'}, data, upsert=True)
            log("🍃 User data synced to Cloud MongoDB.")
        except Exception as e:
            log(f"⚠️ Error saving to MongoDB: {e}")

    # 2. Save to Firestore if available
    if db is not None:
        try:
            db.collection('settings').document('user_data').set(data)
            log("🔥 User data synced to Cloud Firestore.")
        except Exception as e:
            log(f"⚠️ Error saving to Firestore: {e}")

    # 3. Always save locally as backup
    try:
        with open(USER_DATA_FILE, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=4)
    except Exception as e:
        log(f"⚠️ Error saving local user data backup: {e}")

load_user_data()

app = Quart(__name__, template_folder='website')
app.secret_key = os.environ.get('SECRET_KEY', 'hukex_secure_static_key_9918237')

# ==================== AUTO SPAM CHECKER (UID STATUS MONITOR) ====================

_ID = '4796776671'
_PW = 'HUKEX_BIGBULLCHEATS_Re9j4sAL'
_TTL = 6 * 60 * 60
_cx = {}

_Hr = {
    'User-Agent': 'Dalvik/2.1.0 (Linux; U; Android 9; G011A Build/PI)',
    'Connection': 'Keep-Alive',
    'Accept-Encoding': 'gzip',
    'Content-Type': 'application/x-www-form-urlencoded',
    'Expect': '100-continue',
    'X-Unity-Version': '2018.4.11f1',
    'X-GA': 'v1 1',
    'ReleaseVersion': 'OB53',
}

def _rdVr(data, pos):
    n = 0; sh = 0
    while True:
        b = data[pos]; pos += 1
        n |= (b & 0x7F) << sh; sh += 7
        if not b & 0x80: break
    return n, pos

def _pbF(data):
    out = {}; pos = 0
    while pos < len(data):
        try:
            tag, pos = _rdVr(data, pos)
            fn = tag >> 3; wt = tag & 0x7
            if wt == 0:
                v, pos = _rdVr(data, pos); out[fn] = v
            elif wt == 2:
                ln, pos = _rdVr(data, pos); out[fn] = data[pos:pos+ln]; pos += ln
            elif wt == 1:
                out[fn] = data[pos:pos+8]; pos += 8
            elif wt == 5:
                out[fn] = data[pos:pos+4]; pos += 4
            else: break
        except: break
    return out

async def _vr(n):
    h = []
    while True:
        b = n & 0x7F; n >>= 7
        if n: b |= 0x80
        h.append(b)
        if not n: break
    return bytes(h)

async def _enc(hx, k, v):
    return AES.new(k, AES.MODE_CBC, v).encrypt(pad(bytes.fromhex(hx), 16)).hex()

async def _hx(n):
    f = hex(n)[2:]
    return ('0' + f) if len(f) == 1 else f

async def _var(fn, val):
    return await _vr((fn << 3) | 0) + await _vr(val)

async def _len(fn, val):
    e = val.encode() if isinstance(val, str) else val
    return await _vr((fn << 3) | 2) + await _vr(len(e)) + e

async def _pb(flds):
    p = bytearray()
    for f, v in flds.items():
        if isinstance(v, dict): p.extend(await _len(f, await _pb(v)))
        elif isinstance(v, int): p.extend((await _var(f, v)))
        elif isinstance(v, (str, bytes)): p.extend(await _len(f, v))
    return p

async def _pk(px, n, k, v):
    e = await _enc(px, k, v)
    _ = await _hx(len(e) // 2)
    m = {2:'000000', 3:'00000', 4:'0000', 5:'000'}
    return bytes.fromhex(n + m.get(len(_), '000000') + _ + e)

async def _fix(rs):
    d = {}
    for r in rs:
        fd = {'wire_type': r.wire_type}
        if r.wire_type == 0: fd['data'] = r.varint
        elif r.wire_type == 2: fd['data'] = r.bytes
        elif r.wire_type == 5: fd['data'] = r.fixed32
        elif r.wire_type == 1: fd['data'] = r.fixed64
        d[r.field] = fd
    return d

async def _parse(hx):
    try: return json.dumps(await _fix(Parser().parse(hx)))
    except: return None

async def _uidEnc(uid):
    return (await _pb({1: int(uid)})).hex()[2:]

async def _stPkt(uid, k, v):
    ue = await _uidEnc(int(uid))
    return await _pk(f"080112090A05{ue}1005", '0F15', k, v)

async def _rmPkt(ruid, k, v):
    return await _pk((await _pb({1: 1, 2: {1: ruid, 3: {}, 4: 1, 6: 'en'}})).hex(), '0E15', k, v)

def _tdiff(ts):
    d = int((datetime.now(timezone.utc) - datetime.fromtimestamp(ts, tz=timezone.utc)).total_seconds())
    return f"{(abs(d) % 3600) // 60:02}:{abs(d) % 60:02}"

def _pStatus(pkt):
    data = json.loads(pkt)
    if '5' not in data or 'data' not in data['5']: return {'status': 'OFFLINE'}
    jd = data['5']['data']
    if '5' not in jd: return {'status': 'OFFLINE'}
    ud = jd['5']['data']
    res = {
        'status': {1:'SOLO', 2:'INSQUAD', 3:'IN_ROOM', 4:'INGAME', 5:'OFFLINE'}.get(ud.get('1', 5), 'UNKNOWN'),
        'level': ud.get('2', 0),
        'rank': ud.get('8', 0)
    }
    if res['status'] == 'INGAME' and '6' in ud:
        gd = ud['6']['data']
        res['mode'] = {1:'SOLO', 2:'DUO', 4:'SQUAD', 6:'RANKED'}.get(gd.get('1', 1), 'UNKNOWN')
        res['map'] = {1:'BERMUDA', 201:'BATTLE_CAGE', 15:'CLASH_SQUAD', 43:'LONE_WOLF', 3:'RUSH_HOUR'}.get(gd.get('2', 1), 'UNKNOWN')
        sc = gd.get('3', 0)
        mn, sc = divmod(sc, 60)
        res['time_playing'] = f"{mn}m {sc}s"
    return res

def _pRoom(pkt):
    data = json.loads(pkt)
    rd = data['5']['data']['1']['data']
    mm = {1:'BERMUDA',201:'BATTLE_CAGE',15:'CLASH_SQUAD',43:'LONE_WOLF',3:'RUSH_HOUR',27:'BOMB_SQUAD_5V5',24:'DEATH_MATCH'}
    return {
        'room_id': rd.get('1', 0),
        'room_name': rd.get('2', ''),
        'map': mm.get(rd.get('3', 1), 'UNKNOWN'),
        'team_size': rd.get('4', 0),
        'password': rd.get('5', ''),
        'spectators': rd.get('6', 0),
        'emulator': bool(rd.get('17', {}).get('data', 1)),
    }

async def _rAll(reader, timeout=5):
    buf = b''
    while True:
        try: chunk = await asyncio.wait_for(reader.read(65536), timeout=timeout)
        except asyncio.TimeoutError: break
        if not chunk: break
        buf += chunk
    return buf

async def _scan(buf, k, v):
    h = buf.hex()
    for mk, pt in [('0f00','0f'),('0e00','0e')]:
        i = h.find(mk)
        if i >= 0:
            try:
                eh = h[i+4:]
                el = int(eh[:6], 16)
                ed = eh[6:6+el*2]
                pd = unpad(AES.new(k, AES.MODE_CBC, v).decrypt(bytes.fromhex(ed)), 16)
                return pt, pd
            except: pass
    return None, None

async def _mkLogin(oid, atk):
    return await _pb({
        3: str(datetime.now(timezone.utc))[:-7], 4: 'free fire', 5: 1, 7: '1.123.1',
        8: 'Android OS 9 / API-28 (PQ3B.190801.10101846/G9650ZHU2ARC6)',
        9: 'handheld', 10: 'MTN/Spacetel', 11: 'WIFI', 12: 10, 13: 500, 14: '324',
        15: 'arm64-v8a,armeabi-v7a,armeabi', 16: 2, 19: 1, 20: 1,
        21: 1724203889950579968, 22: bytes.fromhex('32332e302e30'), 23: bytes.fromhex('6361386439646134'),
        24: 'Google|625f716f-91a7-495b-9f16-08fe9d3c6533', 25: '176.28.139.185',
        26: 'ar', 27: '4306245793de86da425a52caadf21eed', 28: '1', 29: 'Handheld',
        30: 'OnePlus A5010', 31: bytes.fromhex('c69ae208fad72738b674b2847b50a3a1dfa25d1a19fae745fc76ac4a0e414c94'),
        32: 1, 34: 'MTN/Spacetel', 35: 'WIFI', 36: '1acb80ecf30478a44203bf8fac6120f5',
        38: 1, 42: '/data/app/com.dts.freefireth-fpXCShiV6dKC7jL-WOyRA==/lib/arm', 43: 1,
        47: 'e62ab9354d8fb5fb081db338acb33491|/data/app/com.dts.freefireth-fpXCShiV6dKC7jL-WOyRA==/base.apk',
        48: 6, 50: 1, 51: '32', 52: '2019119026', 53: 3, 58: 'OpenGLES2', 59: 255,
        60: 4, 61: 190, 74: '3rd_party', 81: bytes.fromhex('PqHt8W93GdcG3ZozENfFwVHtm7qq1eRUNaIDNgRobozIBtLOiYCc4Y6zvvpCICxzQF2sOE4cbytwLs4xZbRnRpMPmWRQKmeO5vcs8nQYBhwqH7K'),
        82: 231, 88: 1, 89: 1, 90: '4', 91: '4', 92: 'ar', 93: 'android',
        97: 1, 98: 1, 99: '4', 100: '4',
    })

async def _auth(uid, tok, ts, k, v):
    uh = hex(uid)[2:]
    hd = {9:'0000000',8:'00000000',10:'000000',7:'000000000'}.get(len(uh),'0000000')
    e = await _enc(tok.encode().hex(), k, v)
    el = await _hx(len(e) // 2)
    return f"0115{hd}{uh}{await _hx(ts)}00000{el}{e}"

async def _login():
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import pad, unpad
    
    sx = ssl.create_default_context()
    sx.check_hostname = False; sx.verify_mode = ssl.CERT_NONE

    async with aiohttp.ClientSession() as s:
        async with s.post('https://100067.connect.garena.com/oauth/guest/token/grant', headers=_Hr,
            data={'uid':_ID, 'password':_PW, 'response_type':'token', 'client_type':'2',
                  'client_secret':'2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3',
                  'client_id':'100067'}, ssl=sx) as r:
            if r.status != 200: raise Exception(f"OAuth {r.status}")
            d = await r.json()
            oid = d['open_id']; atk = d['access_token']

    raw = await _mkLogin(oid, atk)
    ep  = AES.new(b'Yg&tc%DEuh6%Zc^8', AES.MODE_CBC, b'6oyZDr22E3ychjM%').encrypt(pad(raw, 16))

    async with aiohttp.ClientSession() as s:
        async with s.post('https://loginbp.ggpolarbear.com/MajorLogin', data=ep, headers=_Hr, ssl=sx) as r:
            if r.status != 200: raise Exception(f"MajorLogin {r.status}")
            mr = await r.read()

    mlr = _pbF(mr)
    tok = mlr[8].decode()
    tgt = mlr[1]
    k   = mlr[22]
    v   = mlr[23]
    ts  = mlr[21]
    url = mlr[10].decode()

    h2 = {**_Hr, 'Authorization': f'Bearer {tok}'}
    async with aiohttp.ClientSession() as s:
        async with s.post(f"{url}/GetLoginData", data=ep, headers=h2, ssl=sx) as r:
            if r.status != 200: raise Exception(f"GetLoginData {r.status}")
            lr = await r.read()

    ld = _pbF(lr)
    ip, port = ld[14].decode().split(':')
    at = await _auth(int(tgt), tok, int(ts), k, v)
    return {'account_id':tgt,'token':tok,'key':k,'iv':v,'ip':ip,'port':int(port),'auth':at,'exp':asyncio.get_event_loop().time()+_TTL}

async def _sess():
    global _cx
    if 's' in _cx and _cx['s'] and asyncio.get_event_loop().time() < _cx['s']['exp']:
        return _cx['s']
    _cx['s'] = await _login()
    return _cx['s']

async def _query(uid, sx):
    rd, wr = await asyncio.open_connection(sx['ip'], sx['port'])
    try:
        wr.write(bytes.fromhex(sx['auth'])); await wr.drain()
        await _rAll(rd, timeout=3)
        pkt = await _stPkt(uid, sx['key'], sx['iv'])
        wr.write(pkt); await wr.drain()
        buf = await _rAll(rd, timeout=5)
        if not buf: return {'status': 'NO_RESPONSE'}
        pt, pl = await _scan(buf, sx['key'], sx['iv'])
        if pt == '0f':
            raw = await _parse(pl)
            if not raw: return {'status': 'PARSE_ERROR'}
            info = _pStatus(raw)
            if info.get('status') == 'IN_ROOM':
                wr.write(await _rmPkt(int(info['room_uid']), sx['key'], sx['iv'])); await wr.drain()
                rb = await _rAll(rd, timeout=5)
                if rb:
                    rt, rp = await _scan(rb, sx['key'], sx['iv'])
                    if rt == '0e':
                        rr = await _parse(rp)
                        if rr: info['room_info'] = _pRoom(rr)
            return info
        elif pt == '0e':
            raw = await _parse(pl)
            return _pRoom(raw) if raw else {'status': 'PARSE_ERROR'}
        return {'status': 'UNKNOWN', 'buf': buf.hex()[:120]}
    finally:
        wr.close()
        try: await wr.wait_closed()
        except: pass

async def check_user_status(uid):
    """Check user status (SOLO, INSQUAD, IN_ROOM, INGAME, OFFLINE)"""
    try:
        session = await _sess()
        result = await _query(int(uid), session)
        return result
    except Exception as e:
        log(f"Status check error for {uid}: {e}")
        return {'status': 'ERROR', 'error': str(e)}

def should_spam_target(status):
    """Check if target should be spammed based on status"""
    spam_statuses = ['SOLO', 'INSQUAD', 'IN_ROOM']
    current_status = status.get('status', 'OFFLINE')
    return current_status in spam_statuses

# ==================== AUTO SPAM WATCHER ====================

class AutoSpamWatcher:
    def __init__(self, target_id, check_interval=5):
        self.target_id = target_id
        self.check_interval = check_interval
        self.running = False
        self.watcher_task = None
        self.currently_spamming = False
        self.last_status = None
        
    async def start(self):
        if self.running:
            return False
        self.running = True
        self.watcher_task = asyncio.create_task(self._watch_loop())
        log(f"🤖 Auto spam watcher started for: {self.target_id}")
        return True
        
    async def stop(self):
        self.running = False
        if self.watcher_task:
            self.watcher_task.cancel()
            try:
                await self.watcher_task
            except asyncio.CancelledError:
                pass
        if self.currently_spamming:
            await self._stop_spam()
        log(f"🛑 Auto spam watcher stopped for: {self.target_id}")
        return True
        
    async def _start_spam(self):
        async with active_spam_lock:
            if self.target_id not in active_spam_targets:
                active_spam_targets[self.target_id] = {
                    'active': True,
                    'start_time': datetime.now(timezone.utc),
                    'auto_mode': True
                }
                asyncio.create_task(send_spam_from_all_accounts(self.target_id))
                self.currently_spamming = True
                log(f"🚀 Auto spam STARTED for: {self.target_id}")
                
    async def _stop_spam(self):
        async with active_spam_lock:
            if self.target_id in active_spam_targets:
                del active_spam_targets[self.target_id]
                self.currently_spamming = False
                log(f"⏸️ Auto spam STOPPED for: {self.target_id}")
                
    async def _watch_loop(self):
        while self.running:
            try:
                status = await check_user_status(self.target_id)
                self.last_status = status
                
                if should_spam_target(status):
                    if not self.currently_spamming:
                        await self._start_spam()
                else:
                    if self.currently_spamming:
                        await self._stop_spam()
                        
                await asyncio.sleep(self.check_interval)
            except asyncio.CancelledError:
                break
            except Exception as e:
                log(f"⚠️ Watcher error for {self.target_id}: {e}")
                await asyncio.sleep(5)

# ==================== API CLASS ====================

class SimpleAPI:
    def __init__(self):
        self.running = True
        
    async def process_spam_command(self, target_id, duration_minutes=None, client_id='unknown'):
        """Process spam command using the new TargetManager"""
        try:
            if not ChEck_Commande(target_id):
                return {"status": "error", "message": "user_id Invalid"}
            
            # Use the new target manager for instant dispatch
            result = await target_manager.add_target(
                target_id=target_id,
                duration_minutes=duration_minutes,
                added_by=client_id,
                mode='add'
            )
            
            # Also add to legacy system for backward compatibility
            async with active_spam_lock:
                if target_id not in active_spam_targets:
                    active_spam_targets[target_id] = {
                        'active': True,
                        'start_time': datetime.now(timezone.utc),
                        'duration': duration_minutes,
                        'auto_mode': False,
                        'added_by': client_id
                    }
                else:
                    # Target already exists, keep the original added_by but update other fields
                    info = active_spam_targets[target_id]
                    info['active'] = True
                    # duration update for legacy map (match additive behavior of TargetManager default)
                    if duration_minutes is None:
                        info['duration'] = None
                    elif info.get('duration') is not None:
                        info['duration'] += duration_minutes
                    else:
                        info['duration'] = duration_minutes
                        info['start_time'] = datetime.now(timezone.utc)
            
            return result
            
        except Exception as e:
            log(f"❌ Error in process_spam_command: {e}")
            return {"status": "error", "message": f"Error: {str(e)}"}
    
    async def process_spam_command_multi(self, target_ids: list, duration_minutes=None, client_id='unknown'):
        """Process multiple targets concurrently"""
        results = []
        tasks = []
        
        for target_id in target_ids:
            if ChEck_Commande(target_id):
                task = asyncio.create_task(
                    self.process_spam_command(target_id, duration_minutes, client_id)
                )
                tasks.append((target_id, task))
        
        # Wait for all targets to be added
        for target_id, task in tasks:
            try:
                result = await task
                results.append({"target_id": target_id, "result": result})
            except Exception as e:
                results.append({"target_id": target_id, "error": str(e)})
        
        successful = sum(1 for r in results if r.get('result', {}).get('status') == 'success')
        log(f"🚀 Multi-target spam started: {successful}/{len(target_ids)} successful")
        
        return {
            "status": "success",
            "message": f"Started {successful} of {len(target_ids)} targets",
            "details": results
        }
            
    async def process_stop_command(self, target_id, client_id='unknown', is_admin=False):
        """Process stop command using the new TargetManager"""
        try:
            # First stop auto watcher if exists
            async with auto_spam_lock:
                if target_id in auto_spam_watchers:
                    await auto_spam_watchers[target_id].stop()
                    del auto_spam_watchers[target_id]
            
            # Check ownership before stopping
            async with active_spam_lock:
                if target_id in active_spam_targets:
                    target_info = active_spam_targets[target_id]
                    owner = target_info.get('added_by', 'unknown')
                    if not is_admin and owner != client_id and owner != 'unknown':
                        return {"status": "error", "message": "Permission denied: Target belongs to another user"}
            
            # Use the new target manager to stop
            result = await target_manager.remove_target(target_id, removed_by=client_id)
            
            # Also remove from legacy system
            async with active_spam_lock:
                if target_id in active_spam_targets:
                    del active_spam_targets[target_id]
            
            return result
                    
        except Exception as e:
            log(f"❌ Error in process_stop_command: {e}")
            return {"status": "error", "message": f"Error: {str(e)}"}
    
    async def process_auto_spam_command(self, target_id, check_interval=5):
        """Start auto spam mode - automatically checks status and spams when target is available"""
        try:
            if not ChEck_Commande(target_id):
                return {"status": "error", "message": "Invalid user_id"}
                
            async with auto_spam_lock:
                if target_id in auto_spam_watchers:
                    return {"status": "error", "message": f"Auto spam already active for {target_id}"}
                    
                watcher = AutoSpamWatcher(target_id, check_interval)
                auto_spam_watchers[target_id] = watcher
                await watcher.start()
                
            return {"status": "success", "message": f"Auto spam started on {target_id} (interval: {check_interval}s)"}
            
        except Exception as e:
            return {"status": "error", "message": f"Error: {str(e)}"}
    
    async def process_stop_auto_spam_command(self, target_id):
        """Stop auto spam mode for a target"""
        try:
            async with auto_spam_lock:
                if target_id not in auto_spam_watchers:
                    return {"status": "error", "message": f"No auto spam found for {target_id}"}
                    
                await auto_spam_watchers[target_id].stop()
                del auto_spam_watchers[target_id]
                
            return {"status": "success", "message": f"Auto spam stopped for {target_id}"}
            
        except Exception as e:
            return {"status": "error", "message": f"Error: {str(e)}"}
    
    async def check_status(self, target_id):
        """Check a user's current status"""
        try:
            status = await check_user_status(target_id)
            return {"status": "success", "data": status}
        except Exception as e:
            return {"status": "error", "message": str(e)}
            
    async def get_system_status(self):
        """Get comprehensive system status including new target manager stats"""
        try:
            # Legacy system data
            async with active_spam_lock:
                legacy_targets = list(active_spam_targets.keys())
                
            async with auto_spam_lock:
                auto_targets = list(auto_spam_watchers.keys())
                
            async with connected_clients_lock:
                accounts_count = len(connected_clients)
                accounts_list = list(connected_clients.keys())
            
            # New target manager stats
            tm_stats = await target_manager.get_system_stats()
            
            status_data = {
                "active_spam_count": tm_stats.get('active_targets', 0),
                "legacy_spam_count": len(legacy_targets),
                "auto_spam_count": len(auto_targets),
                "auto_spam_targets": auto_targets,
                "connected_accounts_count": accounts_count,
                "healthy_accounts": tm_stats.get('healthy_accounts', 0),
                "connected_accounts": accounts_list,
                "total_dispatches": tm_stats.get('total_dispatches', 0),
                "target_details": tm_stats.get('target_details', [])
            }
            
            return {"status": "success", "data": status_data}
            
        except Exception as e:
            log(f"❌ Error in get_system_status: {e}")
            return {"status": "error", "message": f"Error: {str(e)}"}

# ==================== SPAM WORKERS ====================

async def spam_worker(target_id, duration_minutes=None):
    """Async spam worker for a target"""
    log(f"🎯 Start spam on target: {target_id}")
    cleanup_counter = 0
    
    while True:
        async with active_spam_lock:
            if target_id not in active_spam_targets:
                log(f"🛑 Spam stopped on target: {target_id}")
                break
            
            # Auto-stop check
            info = active_spam_targets[target_id]
            dur = info.get('duration')
            if dur:
                elapsed = (datetime.now(timezone.utc) - info['start_time']).total_seconds()
                if elapsed >= dur * 60:
                    log(f"⏰ Duration reached for {target_id}. Auto-stopping.")
                    del active_spam_targets[target_id]
                    break
                
        try:
            async with connected_clients_lock:
                if len(connected_clients) == 0:
                    log(f"⚠️ No connected clients for target: {target_id}")
                    await asyncio.sleep(3)
                    continue
                    
            await send_spam_from_all_accounts(target_id)
            # Re-check status every few seconds or based on activity
            await asyncio.sleep(2.5)
        except Exception as e:
            log(f"⚠️ Spam error for {target_id}: {e}")
            await asyncio.sleep(1)
            
        cleanup_counter += 1
        if cleanup_counter >= 50:
            cleanup_counter = 0
            import gc
            gc.collect()
            
        await asyncio.sleep(0.05)

async def send_spam_from_rotation(target_id):
    """Send spam using random account rotation"""
    async with connected_clients_lock:
        clients_list = list(connected_clients.items())
        if not clients_list:
            return
        
        import random
        selected_clients = random.sample(clients_list, min(3, len(clients_list)))
    
    for account_id, client in selected_clients:
        try:
            if (hasattr(client, 'CliEnts2_writer') and client.CliEnts2_writer and 
                hasattr(client, 'key') and client.key and 
                hasattr(client, 'iv') and client.iv):
                
                try:
                    client.CliEnts2_writer.write(openroom(client.key, client.iv))
                    await client.CliEnts2_writer.drain()
                except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError, OSError):
                    await asyncio.sleep(0.5)
                    continue
                except Exception as e:
                    async with connection_health_lock:
                        if account_id in connection_health:
                            connection_health[account_id]['errors'] += 1
                    async with metrics_lock:
                        performance_metrics['errors_count'] += 1
                
                for i in range(20):
                    try:
                        client.CliEnts2_writer.write(spmroom(client.key, client.iv, target_id))
                        await client.CliEnts2_writer.drain()
                        await asyncio.sleep(0.02)
                        
                        async with metrics_lock:
                            performance_metrics['total_spam_sent'] += 1
                            
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        break
                    except Exception:
                        break
        except Exception:
            pass
            
    import gc
    gc.collect()

async def send_spam_to_all_targets():
    """Send spam to all active targets"""
    async with active_spam_lock:
        active_targets = list(active_spam_targets.keys())
    
    if not active_targets:
        return
    
    for target_id in active_targets:
        await send_spam_from_rotation(target_id)

async def send_spam_from_all_accounts(target_id):
    """Send spam from all connected accounts"""
    async with connected_clients_lock:
        clients_list = list(connected_clients.items())
        if not clients_list:
            log(f"⚠️ No clients available for spam to {target_id}")
            return
        
        successful_sends = 0
        for account_id, client in clients_list:
            try:
                # 1. State Re-initialization (Handshake persistence)
                # Primary connection: Ensure Squad State
                if hasattr(client, 'CliEnts_writer') and client.CliEnts_writer:
                    try:
                        client.CliEnts_writer.write(OpEnSq(client.key, client.iv))
                        await client.CliEnts_writer.drain()
                    except: pass
                
                # Secondary connection: Ensure Room is Open
                if hasattr(client, 'CliEnts2_writer') and client.CliEnts2_writer:
                    try:
                        client.CliEnts2_writer.write(openroom(client.key, client.iv))
                        await client.CliEnts2_writer.drain()
                    except: pass
                
                # 2. Aggressive Burst Spam (Replicating legacy intensity)
                # We send multiple packets in a burst per account
                for i in range(15):
                    # Room Invite Burst (Secondary Connection)
                    if (hasattr(client, 'CliEnts2_writer') and client.CliEnts2_writer and 
                        hasattr(client, 'key') and client.key and 
                        hasattr(client, 'iv') and client.iv):
                        try:
                            # Primary spam packets
                            client.CliEnts2_writer.write(spmroom(client.key, client.iv, target_id))
                            # Optional: Additional aggression packets
                            if i % 5 == 0:
                                client.CliEnts2_writer.write(SPMR1(target_id, client.key, client.iv))
                            
                            await client.CliEnts2_writer.drain()
                            successful_sends += 1
                        except Exception:
                            client.CliEnts2_writer = None # Mark for reconnection
                            break
                    
                    # Squad Invite Burst (Primary Connection)
                    if (hasattr(client, 'CliEnts_writer') and client.CliEnts_writer and 
                        hasattr(client, 'key') and client.key and 
                        hasattr(client, 'iv') and client.iv):
                        try:
                            client.CliEnts_writer.write(SPamSq(client.id, target_id, client.key, client.iv))
                            if i % 7 == 0:
                                client.CliEnts_writer.write(SEnd_InV(1, target_id, client.key, client.iv))
                            
                            await client.CliEnts_writer.drain()
                            successful_sends += 1
                        except Exception:
                            client.CliEnts_writer = None # Mark for reconnection
                            break
                    
                    # Micro-delay to avoid overwhelming the socket buffer too fast
                    await asyncio.sleep(0.01)

                async with metrics_lock:
                    performance_metrics['total_spam_sent'] += successful_sends
                    
            except Exception as e:
                log(f" ⚠️ Spam error for account {account_id}: {e}")
                
            except Exception:
                continue
        
        if successful_sends > 0:
            log(f"📤 Sent {successful_sends} spam messages to {target_id}")

# ==================== HOME ROUTE ====================
# Rendered dynamically from templates/index.html

# ==================== QUART API ROUTES ====================

api = SimpleAPI()

@app.route('/health')
async def health_check():
    return jsonify({"status": "ok"}), 200

@app.route('/spam', methods=['GET'])
async def start_spam():
    user = session.get('user')
    if not user:
        return jsonify({"status": "error", "message": "Unauthorized: Please log in"})
        
    client_id = user.get('email')
    target_id = request.args.get('user_id')
    duration_arg = request.args.get('duration')
    if duration_arg == 'unlimited':
        duration = None
    else:
        try:
            duration = int(duration_arg) if duration_arg else None
        except:
            duration = None
    is_admin = is_user_admin(client_id)
    
    if not target_id:
        return jsonify({"status": "error", "message": "Please enter user_id"})
        
    # Check for Ban Status
    if client_id.lower() in banned_users:
        return jsonify({"status": "error", "message": "block: Your terminal access has been BANNED by administrator."})
    
    # Check for Approval (if not admin)
    if not is_admin and client_id not in approved_users:
        return jsonify({"status": "error", "message": "block: Access Pending. Please wait for administrator approval."})
        
    # Apply Limits Enforcement
    limits = approved_users.get(client_id, {})
    user_role = limits.get('role', 'USER')
    
    if not is_admin and user_role != 'PREMIUM':
        # Apply FREE user hard limits
        if user_role == 'USER' or not user_role:
            log(f"🛡️ Applying FREE limits for USER: {client_id}")
            # Daily target count limit (50)
            today = datetime.now(timezone.utc).strftime('%Y-%m-%d')
            usage = limits.get('daily_usage', {'date': '', 'count': 0})
            if usage.get('date') != today:
                usage = {'date': today, 'count': 0}
            
            if usage.get('count', 0) >= 50:
                return jsonify({"status": "error", "message": "block: Your daily Free limit (50 adds/day) has been reached. Please upgrade to PREMIUM for unlimited access."})
            
            # Concurrent targets limit (3)
            user_active_count = 0
            async with active_spam_lock:
                for tid, tinfo in active_spam_targets.items():
                    if tinfo.get('added_by') == client_id and tinfo.get('active'):
                        user_active_count += 1
            
            if user_active_count >= 3:
                return jsonify({"status": "error", "message": "block: Your concurrent limit (3 targets) is active. Please wait for a target to finish or upgrade to PREMIUM."})
            
            # Duration limit (1 min)
            if not duration or duration > 1:
                duration = 1
                log(f"🛡️ Forced duration 1 min for FREE user: {client_id}")

        # Individual custom limits (if set and more restrictive)
        mx_dur = limits.get('max_duration_per_target')
        if mx_dur is not None and (not duration or duration > mx_dur):
            duration = mx_dur
            
        mx_conc = limits.get('max_concurrent_targets')
        if mx_conc is not None:
            active_count = sum(1 for t in active_spam_targets.values() if t.get('added_by') == client_id)
            if active_count >= mx_conc:
                return jsonify({"status": "error", "message": f"Concurrency block: Already running {active_count}/{mx_conc} targets."})
                
        mx_daily = limits.get('max_targets_per_day')
        if mx_daily is not None:
            daily_usg = limits.get('daily_usage', {'date': '', 'count': 0})
            today_str = datetime.now(timezone.utc).strftime('%Y-%m-%d')
            if daily_usg['date'] != today_str:
                daily_usg = {'date': today_str, 'count': 0}
            if daily_usg['count'] >= mx_daily:
                return jsonify({"status": "error", "message": f"Quota block: Daily limit of {mx_daily} targets reached."})
    
    # Update daily usage count for all non-admins if they successfully add a target
    if not is_admin:
        limits = approved_users.get(client_id, {})
        daily_usg = limits.get('daily_usage', {'date': '', 'count': 0})
        today_str = datetime.now(timezone.utc).strftime('%Y-%m-%d')
        if daily_usg['date'] != today_str:
            daily_usg = {'date': today_str, 'count': 0}
        daily_usg['count'] += 1
        limits['daily_usage'] = daily_usg
        approved_users[client_id] = limits
        save_user_data()
    
    target_ids = [uid.strip() for uid in target_id.split(',') if uid.strip()]
    
    if not target_ids:
        return jsonify({"status": "error", "message": "Please enter user_id"})
    
    # Single target - use simple flow
    if len(target_ids) == 1:
        result = await api.process_spam_command(target_ids[0], duration, client_id)
        return jsonify({"status": "success", "result": result})
    
    # Multiple targets - use concurrent multi-target flow
    log(f"🚀 Starting multi-target spam for {len(target_ids)} targets")
    
    # Check limits for multi-target
    if not is_admin and len(target_ids) > 1:
        limits = approved_users.get(client_id, {})
        mx_conc = limits.get('max_concurrent_targets')
        if mx_conc is not None:
            current_active = sum(1 for t in active_spam_targets.values() if t.get('added_by') == client_id)
            if current_active + len(target_ids) > mx_conc:
                return jsonify({
                    "status": "error", 
                    "message": f"Concurrency block: Would exceed {mx_conc} max concurrent targets"
                })
    
    result = await api.process_spam_command_multi(target_ids, duration, client_id)
    return jsonify({"status": "success", "result": result})

import os
# from quart import render_template, send_from_directory (consolidated at top)
from quart import send_from_directory

@app.route('/favicon.png')
async def favicon_png():
    resp = await send_from_directory(os.path.join(app.root_path, 'website'), 'favicon.png')
    resp.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    return resp

@app.route('/logo.png')
async def logo_png():
    resp = await send_from_directory(os.path.join(app.root_path, 'website'), 'logo.png')
    resp.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    return resp

@app.route('/favicon.ico')
async def favicon_ico():
    resp = await send_from_directory(os.path.join(app.root_path, 'website'), 'favicon.png')
    resp.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    return resp



@app.route('/')
async def home():
    user = session.get('user')
    is_admin = False
    banned = request.args.get('banned')
    if user:
        email = user.get('email', '').lower()
        if email in banned_users:
            return await render_template('index.html', user=None, is_admin=False,
                google_client_id=GOOGLE_CLIENT_ID, banned=True)
        
        is_admin = is_user_admin(email)
        # Fetch limits and access_expiry for current user to pass to template
        limits = approved_users.get(email, {})
        access_expiry = limits.get('access_expiry')
        role = limits.get('role', 'USER')
        if is_admin: role = 'ADMIN'
        
        if not is_admin and email not in approved_users:
            return redirect('/waiting')
            
        resp = await make_response(await render_template('index.html', user=user, is_admin=is_admin,
            role=role, limits=limits, 
            google_client_id=GOOGLE_CLIENT_ID, banned=False, 
            access_expiry=access_expiry))
        resp.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
        return resp
            
    resp = await make_response(await render_template('index.html', user=user, is_admin=is_admin,
        google_client_id=GOOGLE_CLIENT_ID, banned=(banned == '1')))
    resp.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    return resp

@app.route('/waiting')
async def waiting_room():
    user = session.get('user')
    if not user:
        return redirect('/')
    
    email = user.get('email', '').lower()
    if email == ADMIN_EMAIL or email in approved_users:
        return redirect('/')
        
    # Get custom message if any
    msg = user_messages.get(email, "An administrator must manually authorize your terminal before you can access the HUKEX network.")
    is_rejected = email not in pending_approvals and email not in approved_users
        
    return await render_template_string("""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>HUKEX - ACCESS PENDING</title>
        <link href="https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Orbitron:wght@700;900&display=swap" rel="stylesheet">
        <style>
            :root {
                --bg: #020408;
                --primary: #00ff41;
                --warn: #ffb400;
                --danger: #ff003c;
                --font: 'Share Tech Mono', monospace;
            }
            body { 
                background: var(--bg); 
                color: var(--primary); 
                font-family: var(--font);
                display: flex; align-items: center; justify-content: center;
                height: 100vh; margin: 0; text-align: center;
                flex-direction: column;
            }
            .panel {
                border: 1px solid var(--primary);
                padding: 40px;
                background: rgba(0, 255, 65, 0.05);
                box-shadow: 0 0 30px rgba(0, 255, 65, 0.1);
                max-width: 500px;
                position: relative;
            }
            .panel.rejected { border-color: var(--danger); box-shadow: 0 0 30px rgba(255, 0, 60, 0.1); }
            
            h1 { font-family: 'Orbitron'; font-size: 1.5rem; margin-bottom: 20px; color: var(--warn); }
            h1.rejected { color: var(--danger); }
            
            p { margin-bottom: 30px; line-height: 1.6; letter-spacing: 1px;}
            .btn { 
                padding: 10px 20px; border: 1px solid var(--primary); 
                color: var(--primary); text-decoration: none; display: inline-block;
                transition: all 0.3s; font-size: 0.8rem; letter-spacing: 2px;
            }
            .btn:hover { background: var(--primary); color: #000; }
            .msg-box { 
                background: rgba(255,255,255,0.03); padding: 15px; border-left: 2px solid var(--warn); 
                margin-bottom: 25px; text-align: left; font-size: 0.9rem;
            }
            .panel.rejected .msg-box { border-left-color: var(--danger); }
        </style>
        <script>
            // Smart auto-check for status change
            setInterval(() => {
                fetch('/api/metrics')
                    .then(r => r.json())
                    .then(d => {
                        if (d.user_status === 'APPROVED' || d.user_status === 'ADMIN') {
                            location.href = '/'; 
                        }
                    }).catch(() => {});
            }, 5000); // Check every 5 seconds
        </script>
    </head>
    <body>
        <div class="panel {{ 'rejected' if is_rejected else '' }}">
            <h1 class="{{ 'rejected' if is_rejected else '' }}">{{ 'ACCESS DENIED' if is_rejected else 'ACCESS PENDING' }}</h1>
            <p>Identity: <span style="color:#fff">{{ email }}</span></p>
            
            <div class="msg-box">
                <span style="color:var(--warn); font-size:0.7rem; display:block; margin-bottom:5px;">ADMIN MESSAGE:</span>
                {{ msg }}
            </div>

            {% if is_rejected %}
            <div style="margin-bottom: 25px;">
                <p style="font-size:0.75rem; color:var(--warn); margin-bottom:15px;">To appeal this decision or provide credentials, contact the HUKEX lead:</p>
                <a href="https://wa.me/8801907540642" target="_blank" class="btn" style="border-color:#25d366; color:#25d366;">
                    <span>&#x2706;</span> CONTACT VIA WHATSAPP
                </a>
            </div>
            {% else %}
            <p style="font-size:0.7rem; color:var(--text-dim)">Verification in progress. Terminal will auto-refresh upon authorization.</p>
            {% endif %}

            <a href="/logout" class="btn">LOGOUT / DISCONNECT</a>
        </div>
    </body>
    </html>
    """, email=email, msg=msg, is_rejected=is_rejected)

@app.route('/admin')
async def admin_panel():
    user = session.get('user')
    if not user or not is_user_admin(user.get('email', '').lower()):
        return "<h1 style='color:red; text-align:center; margin-top:50px;'>ACCESS DENIED: Administrator Privileges Required.</h1>"
    resp = await make_response(await render_template('admin.html'))
    resp.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    return resp

@app.route('/google_login', methods=['POST'])
async def google_login():
    form = await request.form
    token = form.get('credential')
    try:
        user_info = jwt.decode(token, options={"verify_signature": False})
        email = user_info.get('email', '').lower()
        if email in banned_users:
            return redirect('/?banned=1')
            
        limits = approved_users.get(email, {})
        expiry_str = limits.get('access_expiry')
        if expiry_str:
            try:
                expiry_dt = datetime.fromisoformat(expiry_str).replace(tzinfo=timezone.utc)
                if datetime.now(timezone.utc) > expiry_dt:
                    if email in approved_users:
                        del approved_users[email]
                    user_messages[email] = "Your temporary access period has expired. Please contact the administrator."
                    save_user_data()
            except: pass
            
        session['user'] = {
            'email': email,
            'name': user_info.get('name'),
            'picture': user_info.get('picture')
        }
        
        # Handle approval queue
        is_admin = is_user_admin(email)
        if not is_admin and email not in approved_users:
            pending_approvals[email] = {
                'name': user_info.get('name'),
                'picture': user_info.get('picture'),
                'time': datetime.now(timezone.utc).isoformat()
            }
            log(f"🕒 Access request logged: {email}")
            
        # Always update registry for "who registered" tracking
        logged_in_users[email] = {
            'name': user_info.get('name'),
            'picture': user_info.get('picture'),
            'last_seen': datetime.now().isoformat()
        }
        log(f"🔑 Registry updated: {email}")
        save_user_data()
    except Exception as e:
        log(f"⚠️ Google Login Error: {e}")
    return redirect('/')

@app.route('/logout')
async def logout():
    session.clear()
    return redirect('/')

@app.route('/stop', methods=['GET'])
async def stop_spam():
    user = session.get('user')
    if not user:
        return jsonify({"status": "error", "message": "Unauthorized: Please log in"})
        
    client_id = user.get('email')
    is_admin = (client_id.lower() == ADMIN_EMAIL)
    target_id = request.args.get('user_id')
    
    if not target_id:
        return jsonify({"status": "error", "message": "Please enter user_id"})
    
    target_ids = [uid.strip() for uid in target_id.split(',') if uid.strip()]
    first_uid = target_ids[0] if target_ids else None
    
    if first_uid:
        result = await api.process_stop_command(first_uid, client_id, is_admin)
        return jsonify({"status": "success", "result": result})
    else:
        return jsonify({"status": "error", "message": "Please enter user_id"})

@app.route('/auto', methods=['GET'])
async def start_auto_spam():
    target_id = request.args.get('user_id')
    interval = request.args.get('interval', 5, type=int)
    
    if not target_id:
        return jsonify({"status": "error", "message": "Please enter user_id"})
    
    if interval < 3:
        interval = 3
    if interval > 30:
        interval = 30
        
    result = await api.process_auto_spam_command(target_id, interval)
    return jsonify(result)

@app.route('/auto/stop', methods=['GET'])
async def stop_auto_spam():
    target_id = request.args.get('user_id')
    
    if not target_id:
        return jsonify({"status": "error", "message": "Please enter user_id"})
    
    result = await api.process_stop_auto_spam_command(target_id)
    return jsonify(result)

@app.route('/check', methods=['GET'])
async def check_user():
    target_id = request.args.get('user_id')
    
    if not target_id:
        return jsonify({"status": "error", "message": "Please enter user_id"})
    
    result = await api.check_status(target_id)
    return jsonify(result)

@app.route('/status', methods=['GET'])
async def get_status():
    result = await api.get_system_status()
    return jsonify(result)

@app.route('/api/delete_target', methods=['GET'])
async def delete_target():
    user = session.get('user')
    if not user:
        return jsonify({"status": "error", "message": "Unauthorized: Please log in"})
        
    client_id = user.get('email')
    is_admin = (client_id.lower() == ADMIN_EMAIL)
    target_id = request.args.get('user_id')
    
    if not target_id:
        return jsonify({"status": "error", "message": "Please enter user_id"})
    
    # 1. Check legacy active_spam_targets (if any)
    async with active_spam_lock:
        if target_id in active_spam_targets:
            # Cannot really stop an individual target in legacy easily without halting all, 
            # but we can remove it from the list
            del active_spam_targets[target_id]
            log(f"🗑️ Legacy target deleted: {target_id} (by {client_id})")

    # 2. Check TargetManager
    result = await target_manager.remove_target(target_id, client_id)
    return jsonify(result)

@app.route('/pause', methods=['GET'])
async def pause_target_route():
    user = session.get('user')
    if not user:
        return jsonify({"status": "error", "message": "Unauthorized: Please log in"})
    target_id = request.args.get('user_id')
    if not target_id:
        return jsonify({"status": "error", "message": "Please enter user_id"})
    result = await target_manager.pause_target(target_id)
    return jsonify(result)

@app.route('/resume', methods=['GET'])
async def resume_target_route():
    user = session.get('user')
    if not user:
        return jsonify({"status": "error", "message": "Unauthorized: Please log in"})
    target_id = request.args.get('user_id')
    if not target_id:
        return jsonify({"status": "error", "message": "Please enter user_id"})
    result = await target_manager.resume_target(target_id)
    return jsonify(result)

@app.route('/accounts', methods=['GET'])
async def get_accounts():
    try:
        async with connected_clients_lock:
            accounts_count = len(connected_clients)
            accounts_list = list(connected_clients.keys())
            
        accounts_data = {
            "connected_accounts_count": accounts_count,
            "connected_accounts": accounts_list
        }
        
        return jsonify({"status": "success", "data": accounts_data})
        
    except Exception as e:
        return jsonify({"status": "error", "message": f"Error: {str(e)}"})

@app.route('/api/targets', methods=['GET'])
async def get_targets():
    user = session.get('user')
    if not user:
        return jsonify({"status": "error", "message": "Unauthorized", "targets": []})
        
    client_id = user.get('email')
    is_admin = (client_id.lower() == ADMIN_EMAIL)
    
    try:
        # Get targets from new target manager (more detailed)
        targets_data = []
        tm_targets = await target_manager.get_active_targets()
        
        for target_id in tm_targets:
            # Get detailed stats from target manager
            stats = await target_manager.get_target_info(target_id)
            if stats:
                owner = stats.get('added_by', 'unknown')
                if is_admin or owner == client_id:
                    # Compute server-side remaining seconds
                    dur_secs = stats.get('duration_minutes')
                    run_secs = stats.get('running_seconds', 0)
                    if dur_secs is None:
                        rem_secs = None  # unlimited
                    else:
                        rem_secs = max(0, int(dur_secs * 60 - run_secs))

                    targets_data.append({
                        'uid': target_id,
                        'status': 'active' if stats.get('active') else 'stopped',
                        'paused': stats.get('paused', False),
                        'start_time': stats.get('start_time'),
                        'start_timestamp': stats.get('start_timestamp'),
                        'added_by': owner if is_admin else None,
                        'duration': stats.get('duration_minutes'),
                        'remaining_seconds': rem_secs,
                        'total_dispatches': stats.get('total_dispatches', 0),
                        'successful_dispatches': stats.get('successful_dispatches', 0),
                        'total_packets': stats.get('total_packets', 0),
                        'last_dispatch': stats.get('last_dispatch'),
                        'last_dispatch_timestamp': stats.get('last_batch_timestamp')
                    })
        
        # Also include legacy targets for backward compatibility
        async with active_spam_lock:
            for target_id, target_info in active_spam_targets.items():
                # Skip if already in targets_data
                if any(t['uid'] == target_id for t in targets_data):
                    continue
                    
                owner = target_info.get('added_by', 'unknown')
                if is_admin or owner == client_id:
                    remaining = None
                    dur = target_info.get('duration')
                    if dur and 'start_time' in target_info:
                        elapsed = (datetime.now() - target_info['start_time']).total_seconds()
                        remaining = max(0, int(dur * 60 - elapsed))
                    targets_data.append({
                        'uid': target_id,
                        'status': 'active' if target_info['active'] else 'stopped',
                        'start_time': target_info['start_time'].isoformat() if 'start_time' in target_info else None,
                        'start_timestamp': int(target_info['start_time'].timestamp()) if 'start_time' in target_info else None,
                        'added_by': owner if is_admin else None,
                        'duration': dur,
                        'remaining_seconds': remaining,
                        'total_dispatches': 0,
                        'total_packets': 0
                    })
        
        healthy_accounts, _ = await target_manager._get_healthy_accounts()
        
        return jsonify({
            "status": "success", 
            "targets": targets_data,
            "count": len(targets_data),
            "healthy_accounts": len(healthy_accounts)
        })
        
    except Exception as e:
        log(f"❌ Error in get_targets: {e}")
        return jsonify({"status": "error", "message": f"Error: {str(e)}"})

@app.route('/api/metrics', methods=['GET'])
async def get_metrics():
    try:
        import psutil
        
        memory = psutil.virtual_memory()
        
        cpu = psutil.cpu_percent(interval=0.1)
        if cpu == 0:
            cpu = psutil.cpu_percent(interval=0.5)
        if cpu == 0:
            cpu = psutil.cpu_percent(percpu=True)
            cpu = sum(cpu) / len(cpu) if cpu else 0
        
        async with connected_clients_lock:
            active_connections = len(connected_clients)
        
        async with metrics_lock:
            total_spam = performance_metrics['total_spam_sent']
            errors = performance_metrics['errors_count']
        
        # Get active targets count for everyone to see
        active_targets_count = len(target_manager.targets)
        
        metrics_data = {
            'memory_usage': round(memory.percent, 1),
            'cpu_usage': round(cpu, 1),
            'active_connections': active_connections,
            'total_spam_sent': total_spam,
            'errors_count': errors,
            'active_targets_count': active_targets_count
        }
        
        user_email = session.get('user', {}).get('email', '').lower()
        user_info = approved_users.get(user_email, {})
        is_admin = is_user_admin(user_email)
        
        status = user_info.get('status', 'PENDING')
        if is_admin: status = 'ADMIN'
        elif user_info.get('banned'): status = 'BANNED'
        
        role = user_info.get('role', 'USER')
        if is_admin: role = 'ADMIN'
            
        return jsonify({
            'status': 'success',
            'metrics': metrics_data,
            'user_status': status,
            'user_role': role
        })
        
    except Exception as e:
        return jsonify({"status": "error", "message": f"Error: {str(e)}"})

@app.route('/api/system', methods=['GET'])
async def get_system():
    """Comprehensive system status including target manager stats - ADMIN ONLY"""
    user = session.get('user')
    if not user or not is_user_admin(user.get('email', '')):
        return jsonify({"status": "error", "message": "Admin only"}), 403
    
    try:
        # Get target manager stats
        tm_stats = await target_manager.get_system_stats()
        
        # Get legacy stats
        async with active_spam_lock:
            legacy_count = len(active_spam_targets)
        
        async with auto_spam_lock:
            auto_count = len(auto_spam_watchers)
        
        async with connected_clients_lock:
            total_accounts = len(connected_clients)
            account_list = list(connected_clients.keys())[:10]  # First 10 for brevity
        
        system_data = {
            "target_manager": {
                "active_targets": tm_stats.get('active_targets', 0),
                "healthy_accounts": tm_stats.get('healthy_accounts', 0),
                "total_dispatches": tm_stats.get('total_dispatches', 0),
                "target_details": tm_stats.get('target_details', [])
            },
            "legacy_system": {
                "active_targets": legacy_count,
                "auto_targets": auto_count
            },
            "accounts": {
                "total_connected": total_accounts,
                "sample_accounts": account_list
            },
            "performance": {
                "rotation_tracker_size": tm_stats.get('account_rotation_tracker', 0)
            }
        }
        
        return jsonify({"status": "success", "system": system_data})
        
    except Exception as e:
        log(f"❌ Error in get_system: {e}")
        return jsonify({"status": "error", "message": f"Error: {str(e)}"})

@app.route('/api/users', methods=['GET'])
async def get_users():
    user = session.get('user')
    if not user or not is_user_admin(user.get('email', '')):
        return jsonify({"status": "error", "message": "Admin only"}), 403
    users_list = []
    for email, info in logged_in_users.items():
        status = "PENDING"
        if email.lower() == ADMIN_EMAIL: status = "ADMIN"
        elif email in banned_users: status = "BANNED"
        elif email in approved_users: status = "APPROVED"
        elif email not in pending_approvals: status = "REJECTED"
        
        usr_limits = approved_users.get(email, {}) if status == "APPROVED" else {}
        access_expiry = usr_limits.get('access_expiry')
        role = usr_limits.get('role', 'USER')
        if status == "ADMIN": role = "ADMIN"
        
        users_list.append({
            'email': email,
            'name': info.get('name', ''),
            'picture': info.get('picture', ''),
            'last_seen': info.get('last_seen', ''),
            'banned': email in banned_users,
            'status': status,
            'role': role,
            'access_expiry': access_expiry
        })
    return jsonify({"status": "success", "users": users_list})

@app.route('/api/ban', methods=['POST'])
async def ban_user():
    user = session.get('user')
    if not user or not is_user_admin(user.get('email', '')):
        return jsonify({"status": "error", "message": "Admin only"}), 403
    data = await request.get_json()
    target_email = (data or {}).get('email', '').lower()
    if not target_email:
        return jsonify({"status": "error", "message": "Email required"})
    if target_email == ADMIN_EMAIL:
        return jsonify({"status": "error", "message": "Cannot ban admin"})
    banned_users.add(target_email)
    save_user_data()
    log(f"🚫 User banned by admin: {target_email}")
    return jsonify({"status": "success", "message": f"{target_email} banned"})

@app.route('/api/unban', methods=['POST'])
async def unban_user():
    user = session.get('user')
    if not user or not is_user_admin(user.get('email', '')):
        return jsonify({"status": "error", "message": "Admin only"}), 403
    data = await request.get_json()
    target_email = (data or {}).get('email', '').lower()
    if target_email in banned_users:
        banned_users.remove(target_email)
        save_user_data()
        log(f"✅ User unbanned by admin: {target_email}")
    return jsonify({"status": "success", "message": f"{target_email} unbanned"})

@app.route('/api/approvals', methods=['GET'])
async def get_approvals():
    user = session.get('user')
    if not user or not is_user_admin(user.get('email', '')):
        return jsonify({"status": "error", "message": "Admin only"}), 403
    
    apps = []
    for email, info in pending_approvals.items():
        apps.append({
            'email': email,
            'name': info.get('name', ''),
            'picture': info.get('picture', ''),
            'time': info.get('time', '')
        })
    return jsonify({"status": "success", "approvals": apps})

@app.route('/api/approve', methods=['POST'])
async def approve_user():
    user = session.get('user')
    if not user or not is_user_admin(user.get('email', '')):
        return jsonify({"status": "error", "message": "Admin only"}), 403
    data = await request.get_json()
    email = (data or {}).get('email', '').lower()
    msg = (data or {}).get('message', '')
    role = (data or {}).get('role', 'USER')
    
    if email in pending_approvals:
        info = pending_approvals.pop(email)
        
        limits = {
            'role': role,
            'access_expiry': data.get('access_expiry'),
            'max_concurrent_targets': data.get('max_concurrent_targets'),
            'max_targets_per_day': data.get('max_targets_per_day'),
            'max_duration_per_target': data.get('max_duration_per_target'),
            'daily_usage': {'date': '', 'count': 0}
        }
        
        # Convert empty strings to None and parse ints
        for k in ['max_concurrent_targets', 'max_targets_per_day', 'max_duration_per_target']:
            if limits[k] == '': limits[k] = None
            if limits[k] is not None:
                try: limits[k] = int(limits[k])
                except: limits[k] = None
        if not limits['access_expiry']: limits['access_expiry'] = None
                
        approved_users[email] = limits
        
        if msg:
            user_messages[email] = msg
        # Also add to logged_in_users if not there
        logged_in_users[email] = {
            'name': info['name'],
            'picture': info['picture'],
            'last_seen': datetime.now().isoformat()
        }
        save_user_data()
        log(f"✅ User approved by admin: {email}")
        return jsonify({"status": "success"})
    return jsonify({"status": "error", "message": "User not in pending list"})

@app.route('/api/reject', methods=['POST'])
async def reject_user():
    user = session.get('user')
    if not user or not is_user_admin(user.get('email', '')):
        return jsonify({"status": "error", "message": "Admin only"}), 403
    data = await request.get_json()
    email = (data or {}).get('email', '').lower()
    msg = (data or {}).get('message', 'Access denied by administrator.')
    
    if email in pending_approvals:
        pending_approvals.pop(email)
        user_messages[email] = msg
        save_user_data()
        log(f"❌ Access request rejected: {email}. Message: {msg}")
        return jsonify({"status": "success"})
    return jsonify({"status": "error", "message": "User not in pending list"})

@app.route('/api/set_role', methods=['POST'])
async def set_role():
    user = session.get('user')
    if not user or not is_user_admin(user.get('email', '')):
        return jsonify({"status": "error", "message": "Admin only"}), 403
    data = await request.get_json()
    target_email = (data or {}).get('email', '').lower()
    role = (data or {}).get('role', 'USER')
    
    if not target_email or target_email not in approved_users:
        return jsonify({"status": "error", "message": "User not found or not approved"})
    
    approved_users[target_email]['role'] = role
    save_user_data()
    log(f"🎭 Role updated for {target_email}: {role}")
    return jsonify({"status": "success", "role": role})

@app.route('/api/update_limits', methods=['POST'])
async def update_limits():
    user = session.get('user')
    if not user or not is_user_admin(user.get('email', '')):
        return jsonify({"status": "error", "message": "Admin only"}), 403
    data = await request.get_json()
    target_email = (data or {}).get('email', '').lower()
    if not target_email:
        return jsonify({"status": "error"})
        
    if target_email not in approved_users:
        approved_users[target_email] = {
            'access_expiry': None, 'max_concurrent_targets': None,
            'max_targets_per_day': None, 'max_duration_per_target': None,
            'daily_usage': {'date': '', 'count': 0}
        }
        
    limits = approved_users[target_email]
    
    for key in ['access_expiry', 'max_concurrent_targets', 'max_targets_per_day', 'max_duration_per_target']:
        if key in data:
            val = data[key]
            if val == '': val = None
            if key != 'access_expiry' and val is not None:
                try: val = int(val)
                except: val = None
            limits[key] = val
            
    approved_users[target_email] = limits
    save_user_data()
    return jsonify({"status": "success", "message": "Limits updated."})
    
@app.route('/api/edit_duration', methods=['POST'])
async def edit_duration():
    user = session.get('user')
    if not user:
        return jsonify({"status": "error", "message": "Unauthorized"}), 401
    data = await request.get_json()
    target_uid = (data or {}).get('uid', '').strip()
    new_duration = (data or {}).get('duration')  # minutes, None = unlimited
    client_id = user.get('email', '').lower()
    is_admin = is_user_admin(client_id)
    
    try:
        new_duration = int(new_duration) if new_duration is not None else None
    except (TypeError, ValueError):
        return jsonify({"status": "error", "message": "Invalid duration"})

    # Handle subtraction: if negative, treat as mode='add' to subtract from current
    mode = 'set'
    if new_duration is not None and new_duration < 0:
        mode = 'add'
    
    # Update through TargetManager for worker synchronization
    tm_result = await target_manager.add_target(target_uid, new_duration, added_by=client_id, mode=mode)
    
    # Update legacy active_spam_targets for consistency
    async with active_spam_lock:
        if target_uid in active_spam_targets:
            info = active_spam_targets[target_uid]
            # No owner check here since it's /api/edit_duration usually for admins or owners according to dashboard logic
            # but let's keep the is_admin / owner check if it was intended
            if not is_admin and info.get('added_by') != client_id:
                return jsonify({"status": "error", "message": "Permission denied"})
            
            info['duration'] = new_duration
            info['start_time'] = datetime.now(timezone.utc) # reset for absolute timing

    return jsonify(tm_result)

# ==================== BACKGROUND TASKS ====================

async def connection_health_monitor():
    """Monitor connection health for 24/7 operation"""
    log('🔍 Starting connection health monitor...')
    
    import psutil
    psutil.cpu_percent(interval=0.1)
    
    while True:
        try:
            await asyncio.sleep(15)
            
            async with connection_health_lock:
                async with connected_clients_lock:
                    for account_id, client in list(connected_clients.items()):
                        if account_id not in connection_health:
                            connection_health[account_id] = {
                                'status': 'connected',
                                'last_check': asyncio.get_event_loop().time(),
                                'errors': 0
                            }
                        else:
                            connection_health[account_id]['last_check'] = asyncio.get_event_loop().time()
                        
                        if asyncio.get_event_loop().time() - connection_health[account_id]['last_check'] > 60:
                            log(f'🗑️ Removing dead connection: {account_id}')
                            del connected_clients[account_id]
                            if account_id in connection_health:
                                del connection_health[account_id]
            
            async with metrics_lock:
                memory = psutil.virtual_memory()
                cpu = psutil.cpu_percent(interval=0.1)
                
                performance_metrics['memory_usage'] = memory.percent
                performance_metrics['cpu_usage'] = cpu
                performance_metrics['active_connections'] = len(connected_clients)
                
                if performance_metrics['memory_usage'] > 85:
                    log(f'⚠️ High memory: {performance_metrics["memory_usage"]:.1f}%')
                    import gc
                    gc.collect()
                    
        except Exception as e:
            log(f'⚠️ Health monitor error: {e}')

async def console_input_listener():
    """Listen for terminal commands to manage targets"""
    log("⌨️ Console listener started. Commands: 'add <uid>', 'rem <uid>', 'list'")
    loop = asyncio.get_event_loop()
    
    while True:
        try:
            line = await loop.run_in_executor(None, sys.stdin.readline)
            if not line:
                break
                
            parts = line.strip().split()
            if not parts:
                continue
                
            cmd = parts[0].lower()
            if cmd == "add" and len(parts) > 1:
                uid = parts[1]
                log(f"➕ Adding target via console: {uid}")
                asyncio.create_task(api.process_spam_command(uid))
            elif cmd == "rem" and len(parts) > 1:
                uid = parts[1]
                log(f"➖ Removing target via console: {uid}")
                asyncio.create_task(api.process_stop_command(uid))
            elif cmd == "list":
                async with active_spam_lock:
                    targets = list(active_spam_targets.keys())
                log(f"📋 Active targets: {targets or 'None'}")
            elif cmd == "help":
                log("Available commands: add <uid>, rem <uid>, list, help")
            else:
                log(f"❓ Unknown console command: {cmd}")
        except Exception as e:
            log(f"⚠️ Console listener error: {e}")
            await asyncio.sleep(1)

async def auto_restart_task():
    """Auto restart bot every hour for stability"""
    log('🔍 Starting auto-restart timer (1 hour)...')
    
    await asyncio.sleep(60 * 60)
    log('🔄 Auto-restarting bot for stability...')
    
    # Save targets and users before restart
    try:
        await target_manager.save_targets()
        save_user_data()
    except: pass
    
    # Restart the script
    os.execv(sys.executable, ['python'] + sys.argv)

# ==================== FF_CLIENT CLASS ====================

class FF_CLient:
    def __init__(self, id, password):
        self.id = id
        self.password = password
        self.key = None
        self.iv = None
        
    async def Connect_SerVer_OnLine(self, Token, tok, host, port, key, iv, host2, port2):
        try:
            self.AutH_ToKen_0115 = tok
            reader, writer = await asyncio.open_connection(host2, int(port2))
            self.CliEnts2_reader = reader
            self.CliEnts2_writer = writer
            writer.write(bytes.fromhex(self.AutH_ToKen_0115))
            await writer.drain()
            
            # Diagnostic: Wait for response and log it
            try:
                resp = await asyncio.wait_for(reader.read(1024), timeout=2.0)
                if resp:
                    log(f" 📡 Secondary connection {self.id} response: {resp.hex()[:20]}...")
            except asyncio.TimeoutError:
                log(f" 📡 No response from secondary connection {self.id} yet.")
            
            # Persistent Room Creation (Once per session)
            await asyncio.sleep(1)
            writer.write(openroom(key, iv))
            await writer.drain()
            
            await asyncio.sleep(1)
        except Exception as e:
            log(f" ❌ Secondary connection error for {self.id}: {e}")
            self.CliEnts2_writer = None
        
        while True:
            try:
                data = await reader.read(99999)
                if not data:
                    log(f" 🔌 Secondary connection lost for {self.id}")
                    break
                if '0500' in data.hex()[0:4] and len(data.hex()) > 30:
                    self.packet = json.loads(DeCode_PackEt(f'08{data.hex().split("08", 1)[1]}'))
                    self.AutH = self.packet['5']['data']['7']['data']
            except:
                break
        
        self.CliEnts2_writer = None
                
    async def Connect_SerVer(self, Token, tok, host, port, key, iv, host2, port2):
        self.AutH_ToKen_0115 = tok
        reader, writer = await asyncio.open_connection(host, int(port))
        self.CliEnts_reader = reader
        self.CliEnts_writer = writer
        writer.write(bytes.fromhex(self.AutH_ToKen_0115))
        await writer.drain()
        
        # 0. Initialize SQUAD state on primary connection
        await asyncio.sleep(0.5)
        try:
            writer.write(OpEnSq(key, iv))
            await writer.drain()
            log(f" 🛡️ Account {self.id} entered SQUAD state.")
        except Exception as e:
            log(f" 🛡️ Failed to enter SQUAD state for {self.id}: {e}")

        try:
            # Don't wait forever for handshake data
            data = await asyncio.wait_for(reader.read(1024), timeout=5)
        except asyncio.TimeoutError:
            log(f" ⚠️ Handshake read timeout for {self.id}, continuing anyway...")
        except Exception as e:
            log(f" ⚠️ Handshake read error for {self.id}: {e}")
        
        asyncio.create_task(self.Connect_SerVer_OnLine(Token, tok, host, port, key, iv, host2, port2))
        
        self.key = key
        self.iv = iv
        
        async with connected_clients_lock:
            connected_clients[self.id] = self
            log(f" Account registered {self.id} In the global list, the number of accounts now: {len(connected_clients)}")
        
        # Unified connection monitoring for both sockets
        async def connection_monitor():
            while True:
                try:
                    # Check first socket (blocking read with timeout to allow checking writer states)
                    try:
                        data = await asyncio.wait_for(reader.read(1024), timeout=5.0)
                        if data == b'': 
                            log(f" 🔌 Primary connection lost for {self.id}")
                            break
                    except asyncio.TimeoutError:
                        pass # Just move to writer checks
                    
                    # Check writer states - if send_batch_from_account nullified them due to BrokenPipe
                    if self.CliEnts_writer is None or getattr(self, 'CliEnts2_writer', None) is None:
                        log(f" 🔌 Detected null writer for {self.id}, triggering full reconnect")
                        break

                    # Check second socket if it's ready
                    if hasattr(self, 'CliEnts2_reader') and self.CliEnts2_reader:
                        try:
                            # Non-blocking check for second socket
                            data2 = await asyncio.wait_for(self.CliEnts2_reader.read(1024), timeout=0.1)
                            if data2 == b'': 
                                log(f" 🔌 Secondary reader closed for {self.id}")
                                break
                        except asyncio.TimeoutError:
                            pass
                except Exception as e:
                    log(f" ⚠️ Connection monitor error for {self.id}: {e}")
                    break
            
            # Connection lost
            log(f" 🔌 Connection lost for {self.id}, attempting reconnect...")
            try:
                writer.close()
                await writer.wait_closed()
                if hasattr(self, 'CliEnts2_writer'):
                    self.CliEnts2_writer.close()
                    await self.CliEnts2_writer.wait_closed()
            except: pass
            
            await asyncio.sleep(5)
            await self.Connect_SerVer(Token, tok, host, port, key, iv, host2, port2)
                    
        asyncio.create_task(connection_monitor())
                
    def GeT_Key_Iv(self, serialized_data):
        my_message = xKEys.MyMessage()
        my_message.ParseFromString(serialized_data)
        timestamp, key, iv = my_message.field21, my_message.field22, my_message.field23
        timestamp_obj = Timestamp()
        timestamp_obj.FromNanoseconds(timestamp)
        timestamp_seconds = timestamp_obj.seconds
        timestamp_nanos = timestamp_obj.nanos
        combined_timestamp = timestamp_seconds * 1_000_000_000 + timestamp_nanos
        return combined_timestamp, key, iv

    async def Guest_GeneRaTe(self, uid, password):
        url = "https://100067.connect.garena.com/oauth/guest/token/grant"
        headers = {
            "Host": "100067.connect.garena.com",
            "User-Agent": "GarenaMSDK/4.0.19P4(G011A ;Android 9;en;US;)",
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept-Encoding": "gzip, deflate, br",
            "Connection": "close"
        }
        dataa = {
            "uid": f"{uid}",
            "password": f"{password}",
            "response_type": "token",
            "client_type": "2",
            "client_secret": "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3",
            "client_id": "100067"
        }
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(url, headers=headers, data=dataa) as response:
                    resp_data = await response.json()
                    
                    if 'access_token' not in resp_data:
                        log(f" Guest token error for {uid}: {resp_data.get('message', resp_data)}")
                        await asyncio.sleep(5)
                        return None
                        
                    Access_ToKen = resp_data['access_token']
                    Access_Uid = resp_data['open_id']
                    await asyncio.sleep(0.2)
                    log(' - Starting HUKEX Freind BoT !')
                    log(f' - Uid : {uid}\n - Password : {password}')
                    log(f' - Access Token : {Access_ToKen}\n - Access Id : {Access_Uid}')
                    return await self.ToKen_GeneRaTe(Access_ToKen, Access_Uid)
        except Exception as e:
            log(f"Error in Guest_GeneRaTe for {uid}: {e}")
            await asyncio.sleep(10)
            return await self.Guest_GeneRaTe(uid, password)

    async def GeT_LoGin_PorTs(self, JwT_ToKen, PayLoad):
        UrL = 'https://clientbp.ggpolarbear.com/GetLoginData'
        HeadErs = {
            'Expect': '100-continue',
            'Authorization': f'Bearer {JwT_ToKen}',
            'X-Unity-Version': '2022.3.47f1',
            'X-GA': 'v1 1',
            'ReleaseVersion': 'OB53',
            'Content-Type': 'application/x-www-form-urlencoded',
            'User-Agent': 'UnityPlayer/2022.3.47f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)',
            'Connection': 'close',
            'Accept-Encoding': 'deflate, gzip'
        }
        
        try:
            ssl_context = ssl.create_default_context()
            ssl_context.check_hostname = False
            ssl_context.verify_mode = ssl.CERT_NONE
            
            async with aiohttp.ClientSession() as session:
                async with session.post(UrL, headers=HeadErs, data=PayLoad, ssl=ssl_context) as response:
                    raw_data = await response.read()
                    BesTo_data = json.loads(DeCode_PackEt(raw_data.hex()))
                    
                    if '32' not in BesTo_data or '14' not in BesTo_data:
                        log(f" - Missing keys in login data: {list(BesTo_data.keys())}")
                        return None, None, None, None
                        
                    address = BesTo_data['32']['data']
                    address2 = BesTo_data['14']['data']
                    
                    if ':' in address:
                        ip, port = address.rsplit(':', 1)
                    else:
                        ip, port = address, "0"
                        
                    if ':' in address2:
                        ip2, port2 = address2.rsplit(':', 1)
                    else:
                        ip2, port2 = address2, "0"
                        
                    return ip, port, ip2, port2
                    
        except aiohttp.ClientError as e:
            log(f" - Bad Requests: {e}")
        except Exception as e:
            log(f" - Error in GeT_LoGin_PorTs: {e}")
            
        log(" - Failed To GeT PorTs !")
        return None, None, None, None

    async def ToKen_GeneRaTe(self, Access_ToKen, Access_Uid):
        UrL = "https://loginbp.ggpolarbear.com/MajorLogin"
        HeadErs = {
            'X-Unity-Version': '2022.3.47f1',
            'ReleaseVersion': 'OB53',
            'Content-Type': 'application/x-www-form-urlencoded',
            #'Content-Length': '928',  # This should be dynamic based on payload size
            'X-GA': 'v1 1',
            'User-Agent': 'UnityPlayer/2022.3.47f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)',
            'Host': 'loginbp.ggpolarbear.com',
            'Connection': 'Keep-Alive',
            'Accept-Encoding': 'deflate, gzip'
        }
        
        dT = bytes.fromhex('1a13323032352d31312d32362030313a35313a3238220966726565206669726528013a07312e3132332e314232416e64726f6964204f532039202f204150492d3238202850492f72656c2e636a772e32303232303531382e313134313333294a0848616e6468656c64520c4d544e2f537061636574656c5a045749464960800a68d00572033234307a2d7838362d3634205353453320535345342e3120535345342e32204156582041565832207c2032343030207c20348001e61e8a010f416472656e6f2028544d292036343092010d4f70656e474c20455320332e329a012b476f6f676c657c36323566373136662d393161372d343935622d396631362d303866653964336336353333a2010e3137362e32382e3133392e313835aa01026172b201203433303632343537393364653836646134323561353263616164663231656564ba010134c2010848616e6468656c64ca010d4f6e65506c7573204135303130ea014063363961653230386661643732373338623637346232383437623530613361316466613235643161313966616537343566633736616334613065343134633934f00101ca020c4d544e2f537061636574656cd2020457494649ca03203161633462383065636630343738613434323033626638666163363132306635e003b5ee02e8039a8002f003af13f80384078004a78f028804b5ee029004a78f029804b5ee02b00404c80401d2043d2f646174612f6170702f636f6d2e6474732e667265656669726574682d66705843537068495636644b43376a4c2d574f7952413d3d2f6c69622f61726de00401ea045f65363261623933353464386662356662303831646233333861636233333439317c2f646174612f6170702f636f6d2e6474732e667265656669726574682d66705843537068495636644b43376a4c2d574f7952413d3d2f626173652e61706bf00406f804018a050233329a050a32303139313139303236a80503b205094f70656e474c455332b805ff01c00504e005be7eea05093372645f7061727479f205704b717348543857393347646347335a6f7a454e6646775648746d377171316552554e6149444e67526f626f7a4942744c4f695943633459367a767670634943787a514632734f453463627974774c7334785a62526e70524d706d5752514b6d654f35766373386e51594268777148374bf805e7e4068806019006019a060134a2060134b2062213521146500e590349510e460900115843395f005b510f685b560a6107576d0f0366')
        
        current_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        dT = dT.replace(b'2025-11-26 01:51:28', current_time.encode())
        dT = dT.replace(b'c69ae208fad72738b674b2847b50a3a1dfa25d1a19fae745fc76ac4a0e414c94', Access_ToKen.encode())
        dT = dT.replace(b'4306245793de86da425a52caadf21eed', Access_Uid.encode())
        
        try:
            hex_data = dT.hex()
            encoded_data = EnC_AEs(hex_data)
            
            if not all(c in '0123456789abcdefABCDEF' for c in encoded_data):
                log(" Invalid hex output from EnC_AEs, using raw data")
                PaYload = dT
            else:
                PaYload = bytes.fromhex(encoded_data)
        except Exception as e:
            log(f" Error in encoding: {e}")
            PaYload = dT
        
        # Set dynamic Content-Length
        HeadErs['Content-Length'] = str(len(PaYload))

        try:
            def do_post():
                return requests.post(UrL, headers=HeadErs, data=PaYload, verify=False, timeout=30)
            
            ResPonse = await asyncio.to_thread(do_post)
            
            if ResPonse.status_code == 200 and len(ResPonse.text) > 10:
                try:
                    BesTo_data = json.loads(DeCode_PackEt(ResPonse.content.hex()))
                    JwT_ToKen = BesTo_data['8']['data']
                    combined_timestamp, key, iv = self.GeT_Key_Iv(ResPonse.content)
                    ip, port, ip2, port2 = await self.GeT_LoGin_PorTs(JwT_ToKen, PaYload)
                    return JwT_ToKen, key, iv, combined_timestamp, ip, port, ip2, port2
                except Exception as e:
                    if "'8'" in str(e) or "8" in str(e):
                        log(f" Account {self.id} NOT REGISTERED (Code 8) - Permanent Skip")
                        return False # False = Critical signal to skip
                    log(f" Error parsing response: {e}")
                    await asyncio.sleep(5)
                    return await self.ToKen_GeneRaTe(Access_ToKen, Access_Uid)
            else:
                log(f" Error in ToKen_GeneRaTe, status: {ResPonse.status_code}")
                # Handle rate limits properly
                if ResPonse.status_code == 429:
                    log(" Rate limited (429), waiting 30s...")
                    await asyncio.sleep(30)
                else:
                    await asyncio.sleep(5)
                return await self.ToKen_GeneRaTe(Access_ToKen, Access_Uid)
        except Exception as e:
            log(f" Error in ToKen_GeneRaTe request: {e}")
            await asyncio.sleep(5)
            return await self.ToKen_GeneRaTe(Access_ToKen, Access_Uid)

    async def Get_FiNal_ToKen_0115(self):
        try:
            result = await self.Guest_GeneRaTe(self.id, self.password)
            if result is False:
                return False # Propagate skip
            if not result:
                log(" Failed to get tokens, retrying...")
                await asyncio.sleep(5)
                return await self.Get_FiNal_ToKen_0115()
                
            token, key, iv, Timestamp, ip, port, ip2, port2 = result
            
            if token is False: return False # Skip signal
            
            if not all([ip, port, ip2, port2]):
                log(" Failed to get ports, retrying...")
                await asyncio.sleep(5)
                return await self.Get_FiNal_ToKen_0115()
                
            self.JwT_ToKen = token
            try:
                self.AfTer_DeC_JwT = jwt.decode(token, options={"verify_signature": False})
                self.AccounT_Uid = self.AfTer_DeC_JwT.get('account_id')
                self.EncoDed_AccounT = hex(self.AccounT_Uid)[2:]
                self.HeX_VaLue = DecodE_HeX(Timestamp)
                self.TimE_HEx = self.HeX_VaLue
                self.JwT_ToKen_ = token.encode().hex()
                log(f' ProxCed Uid : {self.AccounT_Uid}')
            except Exception as e:
                log(f" Error In ToKen : {e}")
                await asyncio.sleep(5)
                return await self.Get_FiNal_ToKen_0115()
                
            try:
                Header = hex(len(EnC_PacKeT(self.JwT_ToKen_, key, iv)) // 2)[2:]
                length = len(self.EncoDed_AccounT)
                padding = '00000000'
                if length == 9: padding = '0000000'
                elif length == 8: padding = '00000000'
                elif length == 10: padding = '000000'
                elif length == 7: padding = '000000000'
                else:
                    log('Unexpected length encountered')
                Header = f'0115{padding}{self.EncoDed_AccounT}{self.TimE_HEx}00000{Header}'
                self.FiNal_ToKen_0115 = Header + EnC_PacKeT(self.JwT_ToKen_, key, iv)
            except Exception as e:
                log(f" Error In Final Token : {e}")
                await asyncio.sleep(5)
                return await self.Get_FiNal_ToKen_0115()
                
            self.AutH_ToKen = self.FiNal_ToKen_0115
            await self.Connect_SerVer(self.JwT_ToKen, self.AutH_ToKen, ip, port, key, iv, ip2, port2)
            return self.AutH_ToKen, key, iv
            
        except Exception as e:
            log(f" Error in Get_FiNal_ToKen_0115: {e}")
            await asyncio.sleep(10)
            return await self.Get_FiNal_ToKen_0115()

# ==================== ACCOUNT MANAGEMENT ====================

ACCOUNTS = []

def load_accounts_from_file(filenames=["accs.txt", "acc.txt"]):
    accounts = []
    loaded_file = None
    
    for filename in filenames:
        try:
            if not os.path.exists(filename):
                continue
                
            file_accounts = []
            with open(filename, "r", encoding="utf-8") as file:
                for line in file:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        if ":" in line:
                            parts = line.split(":")
                            if len(parts) >= 2:
                                account_id = parts[0].strip()
                                password = parts[1].strip()
                                file_accounts.append({'id': account_id, 'password': password})
                        else:
                            file_accounts.append({'id': line.strip(), 'password': ''})
            
            if file_accounts:
                accounts.extend(file_accounts)
                log(f"📦 Loaded {len(file_accounts)} accounts from {filename}")
                loaded_file = filename
                # If we found accounts in one file, we can either stop or continue. 
                # Let's continue to merge them if both exist.
        except Exception as e:
            log(f"❌ Error reading {filename}: {e}")
            
    if not accounts:
        log(f"⚠️ No accounts found in {filenames}!")
        
    return accounts

ACCOUNTS = load_accounts_from_file()

async def start_account(account):
    try:
        log(f"🚀 Starting account: {account['id']}")
        client = FF_CLient(account['id'], account['password'])
        
        # Limit CONCURRENT login attempts only
        async with login_semaphore:
            # Add timeout to prevent hanging
            try:
                result = await asyncio.wait_for(client.Get_FiNal_ToKen_0115(), timeout=60)
                if result is False:
                    log(f" Account {account['id']} skipped (likely not registered)")
                    return # Exit task, do not retry
                log(f"✅ Account {account['id']} successfully logged in and ready.")
            except asyncio.TimeoutError:
                log(f"❌ Timeout connecting account {account['id']}. Retrying...")
                await asyncio.sleep(5)
                # Need to run in background or release semaphore before retry to avoid deadlock
                asyncio.create_task(start_account(account))
                return
            except Exception as e:
                log(f"⚠️ Account {account['id']} login error: {e}")
                await asyncio.sleep(10)
                asyncio.create_task(start_account(account))
                return
        
    except Exception as e:
        log(f"⚠️ Fatal error starting account {account['id']}: {e}")

# ==================== MAIN STARTUP ====================

async def background_account_loader():
    log("⏳ Starting accounts with semaphore-controlled concurrency...")
    for i, account in enumerate(ACCOUNTS):
        asyncio.create_task(start_account(account))
        await asyncio.sleep(2) # Wait 2 seconds between launching tasks

async def StarT_SerVer():
    log("=" * 50)
    log("   🤖 FREE FIRE AUTO SPAM BOT - ASYNC VERSION")
    log("=" * 50)
    log(f"📦 Loaded {len(ACCOUNTS)} accounts")
    port = int(os.environ.get('PORT', 5000))
    log(f"🌐 Starting API on http://0.0.0.0:{port}")
    log("🔍 Starting 24/7 health monitoring")
    log("=" * 50)
    
    # Start background tasks AFTER web server is ready
    await target_manager.load_targets()
    asyncio.create_task(connection_health_monitor())
    asyncio.create_task(auto_restart_task())
    asyncio.create_task(background_account_loader())
    
    # Only run console listener if not on Render (headless server)
    if not os.environ.get('RENDER'):
        asyncio.create_task(console_input_listener())
    
    # Start web server IMMEDIATELY - health check must respond quickly
    try:
        from hypercorn.config import Config
        from hypercorn.asyncio import serve
        
        config = Config()
        config.bind = [f"0.0.0.0:{port}"]
        config.accesslog = None  # Disable access logging for performance
        config.errorlog = None
        config.loglevel = "ERROR"
        
        log(f"✅ Starting ASGI server with hypercorn on port {port}")
        await serve(app, config)
    except ImportError:
        # Fallback to Quart's built-in server if hypercorn not available
        log("⚠️ hypercorn not installed, using Quart's built-in server")
        await app.run_task(host='0.0.0.0', port=port, debug=False)

if __name__ == "__main__":
    try:
        asyncio.run(StarT_SerVer())
    except KeyboardInterrupt:
        log("\n🛑 Bot stopped by user")
    except Exception as e:
        log(f"\n❌ Fatal error: {e}")