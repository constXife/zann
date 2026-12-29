// Opt-in CDP profiling for the synthetic fixture. Keep only timings from a
// fixed allowlist in memory. Stop tracing before clicking a login.
import assert from 'node:assert/strict';
import { preloaded } from './fixture.mjs';

const macDisplay = process.platform === 'darwin' && process.argv.includes('--headed');
const categories = 'devtools.timeline,blink.user_timing,disabled-by-default-devtools.timeline.frame,benchmark,cc,viz' +
  (macDisplay ? ',gpu' : '');
const caCommit = 'CommitPresentedFrameToCA';
const swap = 'SwapEndToPresentationCompositorFrame';
const submit = 'SubmitCompositorFrameToPresentationCompositorFrame';
const receive = 'ReceiveCompositorFrameToStartDraw';
const events = new Set([submit, receive, swap, 'zann-list-dom', 'BeginFrame', 'DrawFrame', 'UpdateLayoutTree', 'Layout', 'PrePaint', 'Paint']);

export async function traceRender(site) {
  // Read the child viewport outside the trace. The owner's CSS height can
  // change while a hidden cross-process iframe still has its old viewport.
  const frame = await preloaded(site);
  const viewportBefore = await frame.evaluate(() => innerHeight);
  const session = await site.context().newCDPSession(site);
  const timing = [];
  session.on('Tracing.dataCollected', ({ value }) => {
    for (const { name, pid, tid, ts, dur, ph, id2, args } of value) {
      if (macDisplay && name === caCommit) timing.push({ name, ts, untilDisplay: args.now_to_display });
      if (events.has(name)) timing.push({ name, pid, tid, ts, dur, ph, id: id2?.local });
    }
  });
  await session.send('Tracing.start', { categories, transferMode: 'ReportEvents' });
  return async view => {
    const complete = new Promise(resolve => session.once('Tracing.tracingComplete', resolve));
    await session.send('Tracing.end');
    await complete;
    await session.detach();
    const geometry = await frame.evaluate(() => ({
      viewportAfter: innerHeight, mountedRows: document.querySelectorAll('.match').length,
      mountedIcons: document.querySelectorAll('.match canvas.site-icon').length
    }));
    return { viewportBefore, ...geometry, ...summarize(timing, view.paint - view.mark) };
  };
}

export function frameBudget(view, form, trace) {
  const focusToMark = view.mark - form.focus;
  const pointerToMark = view.mark - form.pointer;
  return { ...trace, focusToMark,
    ...(macDisplay && { focusToCACommit: focusToMark + trace.markToCACommit }),
    pointerToSubmit: pointerToMark + trace.markToSubmit,
    focusToSubmit: focusToMark + trace.markToSubmit, pointerToSwap: pointerToMark + trace.markToSwap,
    focusToSwap: focusToMark + trace.markToSwap, focusToFeedback: focusToMark + trace.markToFeedback,
    focusToElement: view.paint - form.focus };
}

export function withinFrame(rows) {
  const counts = {};
  for (const key of ['pointerToSubmit', 'focusToSubmit', 'pointerToSwap', 'focusToSwap', 'focusToFeedback', 'focusToElement', 'markToSwap']) {
    counts[key] = rows.filter(row => row[key] <= 1000 / 120).length;
  }
  return { samples: rows.length, ...counts };
}

// The GPU process supplies a predicted display timestamp when it commits
// the layer tree. Match it to the renderer's feedback, not just the nearest
// commit from any window. All trace times here are in microseconds.
function macPresentation(timing, mark, startDraw, swapped, presented) {
  const commits = timing.filter(e => e.name === caCommit && e.ts >= startDraw.ts &&
    e.ts <= swapped.ts && Math.abs(e.ts + e.untilDisplay - presented.ts) < 100);
  assert.equal(commits.length, 1, 'expected a unique Core Animation commit for the iframe swap');
  const [commit] = commits;
  return {
    markToCACommit: (commit.ts - mark) / 1000,
    commitToDisplayTarget: commit.untilDisplay / 1000,
    commitToSwapEnd: (swapped.ts - commit.ts) / 1000
  };
}

function summarize(timing, elapsed) {
  // Tracing timestamps are monotonic microseconds. Only use relative spans
  // from the chooser mark. The top document has a separate renderer.
  timing.sort((a, b) => a.ts - b.ts);
  const marks = timing.filter(e => e.name === 'zann-list-dom');
  assert.equal(marks.length, 1, 'expected one list publication');
  const [{ pid, tid, ts }] = marks;
  const renderer = timing.filter(e => e.pid === pid);
  const frames = renderer.filter(e => e.name === 'BeginFrame');
  const intervals = frames.slice(1).map((e, i) => e.ts - frames[i].ts).sort((a, b) => a - b);
  const window = renderer.filter(e => e.ts >= ts && e.ts <= ts + elapsed * 1000);
  const paint = window.find(e => e.tid === tid && e.name === 'Paint');
  assert(paint, 'missing iframe Paint');
  const draw = window.find(e => e.name === 'DrawFrame' && e.ts >= paint.ts);
  assert(draw, 'missing iframe DrawFrame');
  // Pair the async swap and presentation events inside the iframe's
  // renderer. Other renderers can submit to the very same display frame.
  const swapped = renderer.find(e => e.name === swap && e.ph === 'b' && e.ts >= draw.ts);
  assert(swapped?.id, 'missing iframe swap');
  // Submission to Viz precedes swap completion. Match both stages to the
  // same renderer frame even when multiple surfaces update together.
  const submitted = renderer.findLast(e => e.name === submit && e.ph === 'b' &&
    e.id === swapped.id && e.ts >= paint.ts && e.ts <= swapped.ts);
  assert(submitted, 'missing matching iframe submission');
  const received = renderer.find(e => e.name === receive && e.ph === 'b' &&
    e.id === swapped.id && e.ts >= submitted.ts && e.ts <= swapped.ts);
  assert(received, 'missing iframe receipt in Viz');
  const startDraw = renderer.find(e => e.name === receive && e.ph === 'e' &&
    e.id === swapped.id && e.ts >= received.ts && e.ts <= swapped.ts);
  assert(startDraw, 'missing start of display drawing in Viz');
  const presented = renderer.find(e => e.name === swap && e.ph === 'e' && e.id === swapped.id && e.ts >= swapped.ts);
  assert(presented, 'missing iframe presentation feedback');
  // Paint spans may nest. Count their union rather than adding parent and child.
  function work(name) {
    let end = ts, total = 0;
    for (const e of window) {
      if (e.tid !== tid || e.name !== name || !e.dur) continue;
      total += Math.max(0, e.ts + e.dur - Math.max(end, e.ts));
      end = Math.max(end, e.ts + e.dur);
    }
    return total / 1000;
  }
  return {
    ...(macDisplay && macPresentation(timing, ts, startDraw, swapped, presented)),
    markToSubmit: (submitted.ts - ts) / 1000,
    submitToReceive: (received.ts - submitted.ts) / 1000,
    receiveToStartDraw: (startDraw.ts - received.ts) / 1000,
    startDrawToSwap: (swapped.ts - startDraw.ts) / 1000,
    markToSwap: (swapped.ts - ts) / 1000,
    markToFeedback: (presented.ts - ts) / 1000,
    domToRender: elapsed, domToFirstPaint: (paint.ts - ts) / 1000,
    firstPaintToDraw: (draw.ts - paint.ts) / 1000,
    drawToRender: elapsed - (draw.ts - ts) / 1000,
    drawToSwap: (swapped.ts - draw.ts) / 1000,
    swapToPresentation: (presented.ts - swapped.ts) / 1000,
    presentationToElement: elapsed - (presented.ts - ts) / 1000,
    updateStyle: work('UpdateLayoutTree'), layout: work('Layout'),
    prePaint: work('PrePaint'), paint: work('Paint'),
    frameInterval: intervals[Math.floor(intervals.length / 2)] / 1000
  };
}
