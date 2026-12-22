def commit_name: "debar-security/debar@\(.)";

def issue_names: map("debar-security/debar#\(.)") | join(", ");

def reported_judgements:
  [.cache_entries[] as $entry
    | $entry.key
    | capture("^reported-debar-(?<commit>.+)-harness-(?<harness>.+)-(?<outcome>passed|failed)-(?<run>[0-9]+)$")
    | {commit, state: .outcome, created_at: $entry.created_at}];

def commit_states:
  (reported_judgements | group_by(.commit)
    | map({key: .[0].commit, value: (sort_by(.created_at) | last | .state)}) | from_entries) as $reported
  | (.runs | map(select(.commit != null))) as $runs
  | ([$runs[].commit] + [.closed[].commit] | unique)
  | map(. as $commit
      | [$runs[] | select(.commit == $commit)] as $mine
      | {
          commit: $commit,
          state: (
            if any($mine[]; .status != "completed") then "inflight"
            elif $reported[$commit] != null then $reported[$commit]
            else null
            end),
          earlier_runs: [$mine[] | select(.status == "completed") | {id, conclusion}] | sort_by(.id)
        });

def waiting_groups($states):
  ($states | map(select(.state != null) | {key: .commit, value: true}) | from_entries) as $judged
  | .closed
  | group_by(.commit)
  | map({
      commit: .[0].commit,
      issues: (map(.issue) | sort)
    })
  | map(select($judged[.commit] | not))
  | map(. as $group | . + {earlier_runs: ([$states[] | select(.commit == $group.commit) | .earlier_runs] | first // [])});

def state_mode:
  commit_states as $states
  | waiting_groups($states) as $waiting
  | [$states[] | select(.state != null) | {commit, state}] as $ledger
  | {
      waiting: $waiting,
      ledger: $ledger,
      judgement_in_flight_for_unknown_commit: any(.runs[]; .commit == null and .status != "completed"),
      regression_open: .regression_open,
      pairs: [$waiting[].commit as $waiting_commit | $ledger[] | [$waiting_commit, .commit]]
    };

def contains_commit($relations; $outer; $inner):
  $outer == $inner
  or any($relations[];
    (.base == $inner and .head == $outer and (.status == "ahead" or .status == "identical"))
    or (.base == $outer and .head == $inner and (.status == "behind" or .status == "identical")));

def earlier_runs_note($group):
  "\($group.commit | commit_name), which closed \($group.issues | issue_names): an earlier run did not report it from main: "
  + ($group.earlier_runs | map("run \(.id) (\(.conclusion))") | join(", "));

def attempts_before_giving_up: 3;

def newest_first_key:
  if .age == null then [1, 0, .commit] else [0, .age, .commit] end;

def plan_mode:
  . as $state
  | $state.ledger as $ledger
  | $state.relations as $relations
  | ($state.judgement_in_flight_for_unknown_commit or any($ledger[]; .state == "inflight")) as $one_in_flight
  | $state.regression_open as $regression_open
  | $state.ages as $ages
  | [$state.waiting[]
      | . as $group
      | . + {
          age: $ages[$group.commit],
          attempted: [$group.earlier_runs[] | select(.conclusion == "success" or .conclusion == "failure") | .id],
          covered_by: ([$ledger[] | select(.state == "passed" and contains_commit($relations; .commit; $group.commit)) | .commit] | first),
          awaiting: ([$ledger[] | select(.state == "inflight" and contains_commit($relations; .commit; $group.commit)) | .commit] | first),
          under_failure: any($ledger[]; .state == "failed" and contains_commit($relations; .commit; $group.commit)),
          above_failure: ([$ledger[] | select(.state == "failed" and .commit != $group.commit and contains_commit($relations; $group.commit; .commit)) | .commit] | first)
        }] as $groups
  | ($groups | map(select(.covered_by == null and .awaiting == null))) as $unsettled
  | ($unsettled | map(select(.attempted | length >= attempts_before_giving_up))) as $given_up
  | ($unsettled - $given_up) as $candidates
  | (if $one_in_flight then null
     else
       ($candidates | map(select(.under_failure | not))) as $fresh
       | ($candidates | map(select($regression_open and .under_failure and .above_failure == null))) as $to_attribute
       | if ($fresh | length) > 0 then ($fresh | sort_by(newest_first_key) | first) + {attributing: false}
         elif ($to_attribute | length) > 0 then ($to_attribute | sort_by(newest_first_key) | reverse | .[(length / 2 | floor)]) + {attributing: true}
         else null
         end
     end) as $chosen
  | {
      judge: ($chosen | if . == null then null else {commit, issues, attributing} end),
      gave_up: [$given_up[] | {commit, runs: .attempted}],
      notes: (
        [$state.waiting[] | select(.earlier_runs | length > 0) | . as $group | earlier_runs_note($group)]
        + [$groups[] | select(.age == null and ($state.waiting | length) > 1) | . as $group
            | "\($group.commit | commit_name), which closed \($group.issues | issue_names): is not in debar-security/debar's main, so it is judged after the commits that are"]
        + [$groups[]
            | . as $group
            | "\($group.commit | commit_name), which closed \($group.issues | issue_names): "
              + (if $group.covered_by != null then "covered by the passing judgement of \($group.covered_by | commit_name), which contains it, so it is not judged"
                 elif $group.awaiting != null then "waits for the judgement in flight of \($group.awaiting | commit_name), which contains it"
                 elif ($given_up | any(.commit == $group.commit)) then "is not asked for again: runs \($group.attempted | map(tostring) | join(", ")) each ended without reporting it from main, so something keeps it from being reported; read their logs"
                 elif $group.under_failure and ($regression_open | not) then "needs no attribution: it lies under a failed commit, but no regression issue is open, so there is no difference to find where it came in"
                 elif $group.under_failure and $group.above_failure != null then "needs no judgement of its own: it lies above \($group.above_failure | commit_name), which failed, so the difference came in at or before that commit"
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
