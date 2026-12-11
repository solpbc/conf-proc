# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 sol pbc
"""Scheduler-thread-only extension of the pinned hybrid cache."""
from dataclasses import replace

from sglang.srt.mem_cache.mamba_radix_cache import MambaRadixCache
from sglang.srt.mem_cache.radix_cache import RadixKey


class ScopedMambaCache(MambaRadixCache):
    def configure(self, leases):
        self.leases = leases
        self.draining = set()

    def poll_channels(self):
        self.draining.update(self.leases.ended())
        for key in tuple(self.draining):
            if self.reclaim(key):
                self.draining.remove(key)

    def reclaim(self, key):
        roots = [n for n in self.root_node.children.values() if n.key.extra_key == key]
        # A descendant's full lock propagates all the way to its namespace root.
        if any(n.full_lock_ref for n in roots):
            return False
        stack = roots.copy()
        postorder = []
        while stack:
            node = stack.pop()
            postorder.append(node)
            stack.extend(node.children.values())
        # Delete bottom-up, including split points with no recurrent checkpoint.
        for node in reversed(postorder):
            assert not node.full_lock_ref and not node.mamba_lock_ref and not node.children
            self._record_remove_event(node)
            self.token_to_kv_pool_allocator.free(node.value)
            self.full_lru_list.remove_node(node)
            if node.mamba_value is None:
                self._delete_tombstone_leaf(node)
            else:
                self._free_mamba_value(node.mamba_value)
                self.mamba_lru_list.remove_node(node)
                self._delete_leaf(node)
        return True

    def match_prefix(self, params):
        if params.key.extra_key not in self.leases.sockets:
            if params.req is not None and params.cow_mamba:
                # A previous scheduling attempt could have matched but never
                # entered a batch. Drop its deferred copy on the cold retry.
                params.req.mamba_cow_src_index = None
                params.req.mamba_needs_clear = True
            params = replace(params, key=RadixKey([], None))
        return super().match_prefix(params)

    def cache_finished_req(self, req, is_insert=True):
        return super().cache_finished_req(req, is_insert and req.extra_key in self.leases.sockets)

    def cache_unfinished_req(self, req, chunked=False):
        if req.extra_key in self.leases.sockets:
            return super().cache_unfinished_req(req, chunked)
        # Pinned skip-cache path. Keep private indices and existing tree locks
        # until the scheduler releases this request through cache_finished_req.
        indices = self.req_to_token_pool.req_to_token[req.req_pool_idx, :req.fill_len]
        req.prefix_indices = indices.clone().long()
