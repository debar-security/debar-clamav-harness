def commit_name: "debar-security/debar@\(.)";

def issue_names: map("debar-security/debar#\(.)") | join(", ");

def run_state($judged_keys):
  if .status != "completed" then "inflight"
  elif .conclusion == "success" then "passed"
  elif .conclusion == "failure" and $judged_keys["judgement-debar-\(.commit)-harness-\(.head_sha)"] then "failed"
  else "unfinished"
  end;

def commit_states:
  (.cache_keys | map({key: ., value: true}) | from_entries) as $judged_keys
  | .runs
  | map(. + {state: run_state($judged_keys)})
  | group_by(.commit)
  | map({
      commit: .[0].commit,
      state: (
        if any(.[]; .state == "inflight") then "inflight"
        else [.[] | select(.state == "passed" or .state == "failed")] | sort_by(.created_at) | last | .state
        end),
      unfinished: [.[] | select(.state == "unfinished") | {id, conclusion}] | sort_by(.id)
    });

def waiting_groups($states):
  ($states | map(select(.state != null) | {key: .commit, value: true}) | from_entries) as $judged
  | .closed
  | group_by(.commit)
  | map({
      commit: .[0].commit,
      issues: (map(.issue) | sort),
      closed_at: (map(.closed_at) | min)
    })
  | map(select($judged[.commit] | not))
  | map(. as $group | . + {unfinished: ([$states[] | select(.commit == $group.commit) | .unfinished] | first // [])});

def state_mode:
  commit_states as $states
  | waiting_groups($states) as $waiting
  | [$states[] | select(.state != null) | {commit, state}] as $ledger
  | {
      waiting: $waiting,
      ledger: $ledger,
      pairs: [$waiting[].commit as $waiting_commit | $ledger[] | [$waiting_commit, .commit]]
    };

def contains_commit($relations; $outer; $inner):
  $outer == $inner
  or any($relations[];
    (.base == $inner and .head == $outer and (.status == "ahead" or .status == "identical"))
    or (.base == $outer and .head == $inner and (.status == "behind" or .status == "identical")));

def unfinished_note($group):
  "\($group.commit | commit_name), which closed \($group.issues | issue_names): a judgement ended without judging it: "
  + ($group.unfinished | map("run \(.id) (\(.conclusion))") | join(", "));

def plan_mode:
  . as $state
  | $state.ledger as $ledger
  | $state.relations as $relations
  | any($ledger[]; .state == "inflight") as $one_in_flight
  | [$state.waiting[]
      | . as $group
      | . + {
          covered_by: ([$ledger[] | select(.state == "passed" and contains_commit($relations; .commit; $group.commit)) | .commit] | first),
          awaiting: ([$ledger[] | select(.state == "inflight" and contains_commit($relations; .commit; $group.commit)) | .commit] | first),
          under_failure: any($ledger[]; .state == "failed" and contains_commit($relations; .commit; $group.commit)),
          above_failure: ([$ledger[] | select(.state == "failed" and .commit != $group.commit and contains_commit($relations; $group.commit; .commit)) | .commit] | first)
        }] as $groups
  | ($groups | map(select(.covered_by == null and .awaiting == null))) as $candidates
  | (if $one_in_flight then null
     else
       ($candidates | map(select(.under_failure | not))) as $fresh
       | ($candidates | map(select(.under_failure and .above_failure == null))) as $to_attribute
       | if ($fresh | length) > 0 then ($fresh | sort_by(.closed_at) | last) + {attributing: false}
         elif ($to_attribute | length) > 0 then ($to_attribute | sort_by(.closed_at) | .[(length / 2 | floor)]) + {attributing: true}
         else null
         end
     end) as $chosen
  | {
      judge: ($chosen | if . == null then null else {commit, issues, attributing} end),
      notes: (
        [$state.waiting[] | select(.unfinished | length > 0) | . as $group | unfinished_note($group)]
        + [$groups[]
            | . as $group
            | "\($group.commit | commit_name), which closed \($group.issues | issue_names): "
              + (if $group.covered_by != null then "covered by the passing judgement of \($group.covered_by | commit_name), which contains it, so it is not judged"
                 elif $group.awaiting != null then "waits for the judgement in flight of \($group.awaiting | commit_name), which contains it"
                 elif $group.above_failure != null then "needs no judgement of its own: it lies above \($group.above_failure | commit_name), which failed, so the difference came in at or before that commit"
                 elif $chosen != null and $chosen.commit == $group.commit then "is judged now\(if $chosen.attributing then ", to find whether the difference that a later commit failed came in at or before it" else "" end)"
                 elif $one_in_flight then "waits: a judgement is in flight, and the poll starts one at a time"
                 else "waits its turn: the poll starts one judgement at a time, the newest waiting commit first, and judges the others only if it fails"
                 end)]
      )
    };

if $mode == "state" then state_mode
elif $mode == "plan" then plan_mode
else error("mode must be state or plan")
end
