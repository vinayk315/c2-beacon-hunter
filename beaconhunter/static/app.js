// The dashboard. It draws what the server measured and decides nothing by itself.

const $ = (id) => document.getElementById(id)
const token = document.querySelector('meta[name=token]').content
const still = matchMedia('(prefers-reduced-motion: reduce)')
const INK = '#1c2b4a', HIGH = '#b0102c', MEDIUM = '#8a4b00', CALM = '#7486a8'

const state = {
  data: null, flow: null, version: -1, clock: 0, playing: false, selected: null, fresh: new Map(), dots: [], next: 0, autoplay: false,
}

/** Builds an element. Text is always set as text, because names in a recording can come from an attacker. */
function make(tag, options = {}, ...children) {
  const node = document.createElement(tag)
  for (const [key, value] of Object.entries(options)) {
    if (key === 'text') node.textContent = value
    else if (key === 'on') for (const [name, run] of Object.entries(value)) node.addEventListener(name, run)
    else if (value === true) node.setAttribute(key, '')
    else if (value !== false && value != null) node.setAttribute(key, value)
  }
  node.append(...children)
  return node
}

async function ask(path, body) {
  const options = body === undefined ? {} : { method: 'POST', headers: { 'X-Token': token } }
  if (body instanceof FormData) options.body = body
  else if (body !== undefined) {
    options.headers['Content-Type'] = 'application/json'
    options.body = JSON.stringify(body)
  }
  const response = await fetch(path, options)
  const answer = await response.json().catch(() => ({}))
  if (!response.ok) throw new Error(answer.error || 'The program gave an unexpected answer.')
  return answer
}

function say(text) {
  $('message').textContent = text
  $('message').hidden = !text
}

async function act(run) {
  say('')
  try {
    await run()
    await refresh()
  } catch (error) {
    say(error instanceof TypeError ? 'The program cannot be reached. Check that its window is still open.' : error.message)
  }
}

const day = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' })
const hour = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit', timeZone: 'UTC' })
const time = (value) => `${day.format(value * 1000)}, ${hour.format(value * 1000)}`
const count = (value, one, many = one + 's') => `${value.toLocaleString('en-GB')} ${value === 1 ? one : many}`

// --- following the server ----------------------------------------------------------------------------------------------

let busy = false
async function refresh() {
  if (busy) return
  busy = true
  try {
    const status = await ask('/api/status')
    if (status.version !== state.version) await load(status)
    if (!$('message').hidden && $('message').textContent.startsWith('The program cannot')) say('')
  } finally {
    busy = false
  }
}

async function load(status) {
  const known = state.data
  if (status.state !== 'ready') {
    state.version = status.version
    state.data = state.flow = null
    state.selected = null
    state.playing = false
    if (status.state === 'failed') say(status.error)
    show(status.state === 'reading' ? 'reading' : 'start')
    return
  }
  const data = await ask('/api/data')
  if (data.state !== 'ready') return
  state.version = data.version
  state.data = data
  if (!known || data.live) {
    state.flow = await ask('/api/flow')
    state.next = 0
  }
  if (!known) {
    say('')
    state.fresh.clear()
    state.dots = []
    state.clock = state.autoplay && !still.matches ? data.start : data.end
    state.playing = state.clock === data.start
    state.autoplay = false
    show('work')
  } else if (data.live) state.clock = data.end
  paint(true)
}

function show(part) {
  for (const name of ['start', 'reading', 'work']) $(name).hidden = name !== part
  const working = part === 'work'
  $('source').hidden = $('report').hidden = !working
  $('again').hidden = part === 'start'
  if (part === 'start') drawHero()
}

setInterval(() => refresh().catch(() => say('The program cannot be reached. Check that its window is still open.')), 1500)

// --- what is known at this moment of the recording ---------------------------------------------------------------------

function step() {
  const { steps } = state.data
  let current = null
  for (const item of steps) if (item.time <= state.clock + 1) current = item
  return current ?? { time: state.data.start, findings: [] }
}

/** When each finding was first reported. */
function firstSeen() {
  const seen = new Map()
  for (const item of state.data.steps) for (const finding of item.findings) if (!seen.has(finding.id)) seen.set(finding.id, { at: item.time, finding })
  return seen
}

// --- the page -----------------------------------------------------------------------------------------------------------

let painted = ''
function paint(force = false) {
  const { data } = state
  if (!data) return
  const now = step()
  $('clock').textContent = time(state.clock)
  if (document.activeElement !== $('seek') || state.playing) $('seek').value = 1000 * (state.clock - data.start) / Math.max(1, data.end - data.start)
  $('seek').setAttribute('aria-valuetext', time(state.clock))
  const key = JSON.stringify([state.version, now.time, state.selected])
  if (force || key !== painted) {
    painted = key
    paintTexts(now)
    paintSuspects(now)
    paintDetail(now)
  }
  for (const canvas of document.querySelectorAll('canvas[data-track]')) drawStrip(canvas)
}

function paintTexts(now) {
  const { data } = state
  $('title').textContent = data.live ? `Live: ${data.title}` : data.title
  const facts = [count(data.connections, 'connection'), count(data.lookups, 'name lookup'), count(data.computers, 'computer')]
  if (data.unreadable) facts.push(`${count(data.unreadable, 'damaged line')} skipped`)
  if (data.skipped.length) facts.push(`${count(data.skipped.length, 'file')} passed over`)
  $('facts').textContent = facts.join(', ')
  $('player').hidden = data.live
  $('live').hidden = !data.live
  const where = data.targets.length ? ` New findings are also sent to ${data.targets.map((name) => (name === 'file' ? 'the alert file' : 'BreachGrid')).join(' and ')}.` : ''
  const waiting = data.live && !data.connections && !data.lookups
  $('live').textContent = waiting ? 'Waiting for the first records. Nothing readable is in this folder yet.' : `Following the last 24 hours. Newest record: ${time(data.end)} UTC.${where}`
  $('report').hidden = waiting
  $('play').className = state.playing ? 'playing' : ''
  $('play').setAttribute('aria-label', state.playing ? 'Pause' : 'Play')

  const { length } = now.findings
  const high = now.findings.filter((item) => item.level === 'high').length
  const words = length ? `${count(length, 'suspect')}, ${high} with high priority` : 'No suspects so far'
  if ($('count').textContent !== words) $('count').textContent = words

  $('note').hidden = !data.note || state.clock < data.end - 1
  $('note').textContent = data.note
  $('suggest').hidden = !data.suggestion
  $('suggest').replaceChildren(
    `No computers inside your network were recognised. Most connections start in ${data.suggestion}. Is that your network?`,
    make('button', { type: 'button', text: 'Yes, check it', on: { click: () => act(() => ask('/api/internal', { ranges: data.suggestion })) } }),
  )
  const span = Math.max(1, data.end - data.start)
  $('flags').replaceChildren(...[...firstSeen().values()].map(({ at, finding }) => {
    const flag = make('button', {
      type: 'button', class: finding.level, title: `${time(at)}: ${finding.computer} to ${finding.destination}`,
      'aria-label': `Go to ${time(at)}, when ${finding.computer} to ${finding.destination} was first found`,
      on: { click: () => { jump(at); select(finding.id) } },
    })
    flag.style.left = `${100 * (at - data.start) / span}%`
    return flag
  }))
  paintTable('shared', data.shared.map((item) => [item.destination, item.summary]), (size) => `${count(size, 'steady service')} that many computers use`)
  const mine = new Set(data.rules.map((rule) => rule.place))
  paintTable('trusted', [
    ...data.trusted.map((item) => [`${item.computer} to ${item.destination}`, item.why]),
    ...data.rules.map((rule) => [
      `Your rule: ${rule.place}${rule.computer ? ` for ${rule.computer}` : ''}`, rule.why,
      make('button', { type: 'button', text: 'Stop trusting', on: { click: () => act(() => ask('/api/distrust', rule)) } }),
    ]),
  ], () => `${count(data.trusted.length, 'trusted connection')}${mine.size ? ` and ${count(mine.size, 'rule')} of yours` : ''}`)
}

function paintTable(id, rows, title) {
  $(id).hidden = !rows.length
  $(id).querySelector('summary').textContent = title(rows.length)
  $(id).querySelector('table').replaceChildren(...rows.map(([head, ...cells]) => make('tr', {}, make('th', { scope: 'row', text: head }),
    ...cells.map((cell) => (typeof cell === 'string' ? make('td', { text: cell }) : make('td', {}, cell))))))
}

const STATES = { investigating: 'Being investigated', confirmed: 'Confirmed' }

function paintSuspects(now) {
  const focused = document.activeElement?.dataset?.id
  const list = now.findings.map((item) => {
    const fresh = !state.fresh.has(item.id)
    if (fresh) state.fresh.set(item.id, performance.now())
    const row = make('button', {
      type: 'button', class: `suspect ${item.level}${fresh && state.playing ? ' fresh' : ''}`, 'data-id': item.id,
      'aria-pressed': String(item.id === state.selected), on: { click: () => select(item.id, true) },
    },
    make('span', { class: 'score' }, String(item.score), make('small', { text: item.level === 'high' ? 'High' : 'Medium' })),
    make('span', {},
      make('span', { class: 'who' }, item.computer, make('span', { text: ' calls ' }), item.destination),
      make('span', { class: 'state', text: STATES[item.decision] ?? '' }),
      make('canvas', { 'data-track': item.id, role: 'img', 'aria-label': item.summary })))
    return make('li', {}, row)
  })
  if (!list.length) {
    const words = !state.data.connections && !state.data.lookups ? 'There is nothing to measure yet.' : state.clock >= state.data.end - 1
      ? 'Nothing here keeps a suspicious rhythm. That is a good sign, but not a guarantee.'
      : 'A rhythm needs at least 12 contacts before it can be measured.'
    $('suspects').replaceChildren(make('li', {}, make('p', { class: 'calm', text: words })))
    return
  }
  $('suspects').replaceChildren(...list)
  if (focused) $('suspects').querySelector(`[data-id="${CSS.escape(focused)}"]`)?.focus()
}

function select(id, scroll = false) {
  state.selected = id
  paint(true)
  if (scroll && matchMedia('(max-width: 1080px)').matches) $('detail').scrollIntoView({ behavior: still.matches ? 'auto' : 'smooth' })
}

const KINDS = { beacon: 'Steady check-ins', tunnel: 'Data hidden in name lookups', long: 'Connection open for hours' }
const LINKS = { T1071: 'T1071', 'T1071.001': 'T1071/001', 'T1071.004': 'T1071/004', T1571: 'T1571' }

function paintDetail(now) {
  const item = now.findings.find((finding) => finding.id === state.selected)
  if ($('detail').contains(document.activeElement) && document.activeElement.tagName === 'INPUT' && item) return // do not wipe what is being typed
  if (!item) {
    $('detail').replaceChildren(make('h2', { text: 'Why is it suspicious?' }), make('p', { class: 'calm', text: 'Choose a suspect to see the evidence, its rhythm and what to do next.' }))
    return
  }
  const decide = (decision, text) => make('button', {
    type: 'button', text, 'aria-pressed': String(item.decision === decision), on: { click: () => act(() => ask('/api/decide', { finding: item.id, decision })) },
  })
  const facts = [
    ['Found as', KINDS[item.kind]], ['Computer', item.source === item.computer ? item.source : `${item.computer} (${item.source})`],
    ['Address', item.addresses.join(', ') || 'Only seen in name lookups'], ['Port', `${item.port}, ${item.protocol.toUpperCase()}`],
    ['Active', `${time(item.first)} to ${time(item.last)} UTC`],
  ].flatMap(([name, value]) => [make('dt', { text: name }), make('dd', { text: value })])
  const techniques = make('dd', {}, ...item.techniques.flatMap((name, at) => [at ? ', ' : '',
    make('a', { href: `https://attack.mitre.org/techniques/${LINKS[name]}/`, target: '_blank', rel: 'noreferrer', text: name })]))

  const place = make('input', { name: 'place', value: item.addresses.length === 0 || /[a-z]/i.test(item.destination) ? item.destination : item.addresses[0], required: true, autocomplete: 'off' })
  const why = make('input', { name: 'why', required: true, maxlength: 120, placeholder: 'For example: printer checks its ink', autocomplete: 'off' })
  const only = make('input', { type: 'checkbox', checked: true })
  const trust = make('form', { class: 'trust', on: { submit: (event) => {
    event.preventDefault()
    const rule = { place: place.value, why: why.value, computer: only.checked ? item.source : '' }
    document.activeElement?.blur()
    act(() => ask('/api/trust', rule))
  } } },
  make('label', {}, 'Domain or address', place), make('label', {}, 'Why is it safe?', why),
  make('label', { class: 'tick' }, only, `Only for ${item.computer}`), make('button', { text: 'Trust it' }))

  $('detail').replaceChildren(
    make('h2', { text: `${item.computer} to ${item.destination}` }),
    make('p', { text: item.summary }),
    ...(item.warning ? [make('p', { class: 'warning', text: item.warning })] : []),
    make('h3', { text: `Why it scores ${item.score} out of 100` }),
    ...item.reasons.map((reason) => {
      const bar = make('div')
      bar.style.width = `${reason.out_of ? 100 * reason.points / reason.out_of : 0}%`
      return make('div', { class: 'reason' }, make('b', { text: reason.check }),
        make('i', { text: reason.out_of ? `${Math.round(reason.points)} of ${reason.out_of}` : 'Not counted' }), make('div', { class: 'gauge' }, bar), make('p', { text: reason.text }))
    }),
    ...(item.kind === 'beacon' ? [make('h3', { text: 'Waiting time between contacts' }), make('canvas', { id: 'gaps', role: 'img', 'aria-label': `The waiting time is usually about ${span(item.interval)}.` })] : []),
    make('h3', { text: 'What to do next' }), make('ol', { class: 'steps' }, ...item.advice.map((text) => make('li', { text }))),
    make('h3', { text: 'Your decision' }),
    make('div', { class: 'decide', role: 'group', 'aria-label': 'Your decision' }, decide('new', 'Not looked at'), decide('investigating', 'Investigating'), decide('confirmed', 'Confirmed')),
    make('h3', { text: 'Is it harmless?' }), trust,
    make('h3', { text: 'Facts' }), make('dl', { class: 'facts' }, ...facts, make('dt', { text: 'MITRE ATT&CK' }), techniques),
  )
  if (item.kind === 'beacon') drawGaps($('gaps'), item)
}

function span(seconds) {
  for (const [size, name] of [[3600, 'hour'], [60, 'minute']]) if (seconds >= size) return count(Math.round(10 * seconds / size) / 10, name)
  return count(Math.round(10 * seconds) / 10, 'second')
}

// --- drawing -----------------------------------------------------------------------------------------------------------

function surface(canvas) {
  const ratio = devicePixelRatio || 1, width = canvas.clientWidth, height = canvas.clientHeight
  if (canvas.width !== Math.round(width * ratio) || canvas.height !== Math.round(height * ratio)) {
    canvas.width = Math.round(width * ratio)
    canvas.height = Math.round(height * ratio)
  }
  const pen = canvas.getContext('2d')
  pen.setTransform(ratio, 0, 0, ratio, 0, 0)
  pen.clearRect(0, 0, width, height)
  return [pen, width, height]
}

function paper(pen, width, height) {
  pen.fillStyle = '#fff7f6'
  pen.fillRect(0, 0, width, height)
  for (const [gap, colour] of [[10, '#f8dfdc'], [50, '#efbdb7']]) {
    pen.strokeStyle = colour
    pen.lineWidth = 1
    pen.beginPath()
    for (let x = 0.5; x < width; x += gap) pen.moveTo(x, 0), pen.lineTo(x, height)
    for (let y = 0.5; y < height; y += gap) pen.moveTo(0, y), pen.lineTo(width, y)
    pen.stroke()
  }
}

/** One heartbeat of an ECG at x, with the given height. */
function beat(pen, x, base, size, wide) {
  pen.lineTo(x - 2 * wide, base)
  pen.lineTo(x - wide, base + size * 0.12)
  pen.lineTo(x, base - size)
  pen.lineTo(x + wide, base + size * 0.28)
  pen.lineTo(x + 2 * wide, base)
}

function drawStrip(canvas) {
  const { data } = state, track = data.tracks[canvas.dataset.track]
  if (!track || !canvas.clientWidth) return
  const [pen, width, height] = surface(canvas)
  paper(pen, width, height)
  const length = Math.max(1, data.end - data.start), base = height - 14, now = width * (state.clock - data.start) / length
  const biggest = Math.max(1, ...track.sizes)
  const open = track.lasted.length > 0
  const bars = new Map() // several contacts can share one pixel column
  track.times.forEach((at, index) => {
    if (at > state.clock || open) return
    const x = Math.round(width * (at - data.start) / length / 1.5) * 1.5
    bars.set(x, Math.max(bars.get(x) ?? 0, track.sizes[index] / biggest))
  })
  const crowded = bars.size > width / 9
  pen.strokeStyle = INK
  pen.lineWidth = crowded ? 1 : 1.5
  pen.lineJoin = 'round'
  pen.beginPath()
  pen.moveTo(0, base)
  for (const [x, share] of bars) beat(pen, x, base, (height - 20) * (0.45 + 0.55 * share), crowded ? 0.6 : 2)
  pen.lineTo(now, base)
  pen.stroke()
  track.lasted.forEach((seconds, index) => { // an open line is a block, not a beat
    const from = track.times[index], to = Math.min(from + seconds, state.clock)
    if (to <= from) return
    pen.fillStyle = 'rgba(28, 43, 74, .22)'
    const x = width * (from - data.start) / length, wide = Math.max(2, width * (to - from) / length)
    pen.fillRect(x, 10, wide, base - 10)
    pen.strokeRect(x, 10, wide, base - 10)
  })
  if (state.clock < data.end - 1) {
    pen.fillStyle = HIGH
    pen.beginPath()
    pen.arc(now, base, 3.5, 0, 7)
    pen.fill()
  }
}

/** Each dot is one waiting time. A beacon makes a flat line, a person makes a cloud. */
function drawGaps(canvas, item) {
  const track = state.data.tracks[item.id]
  if (!canvas?.clientWidth) return
  const [pen, width, height] = surface(canvas)
  paper(pen, width, height)
  const gaps = (track?.gaps ?? []).filter(([at]) => at <= state.clock)
  if (!gaps.length) return
  const top = Math.max(item.interval * 2.2, 1), length = Math.max(1, state.data.end - state.data.start)
  const y = (gap) => height - 8 - (height - 26) * Math.min(1, gap / top)
  pen.fillStyle = INK
  for (const [at, gap] of gaps) pen.fillRect(width * (at - state.data.start) / length - 1.25, y(gap) - 1.25, 2.5, 2.5)
  const words = item.reasons[0].text.startsWith('No fixed') ? 'no fixed waiting time' : `usually ${span(item.interval)}`
  pen.font = '600 13px Archivo, sans-serif'
  const room = pen.measureText(words).width + 12
  pen.fillStyle = '#ffffff'
  pen.fillRect(6, 6, room, 21)
  pen.fillStyle = INK
  pen.fillText(words, 12, 21)
}

const ease = (share) => (share < 0.5 ? 2 * share * share : 1 - (2 - 2 * share) ** 2 / 2)

function drawNet(now) {
  const { flow, data } = state, canvas = $('net')
  if (!flow?.computers.length) { canvas.style.height = '0'; return }
  const rows = Math.max(flow.computers.length, flow.places.length)
  canvas.style.height = `${Math.max(300, Math.min(620, rows * 15 + 40))}px`
  const [pen, width, height] = surface(canvas)
  const small = width < 700, left = small ? 96 : 190, right = width - (small ? 130 : 290)
  const y = (at, many) => 24 + (height - 44) * (many === 1 ? 0.5 : at / (many - 1))
  const computerY = (at) => y(at, flow.computers.length), placeY = (at) => y(at, flow.places.length)
  const found = now.findings.map((item) => ({
    level: item.level, selected: item.id === state.selected,
    from: flow.computers.findIndex((entry) => entry.address === item.source),
    to: flow.places.findIndex((name) => name === item.destination || item.destination.endsWith(`.${name}`) || inBlock(item.destination, name)),
  })).filter((item) => item.from >= 0 && item.to >= 0)
  const curve = (from, to) => {
    const middle = (left + right) / 2
    pen.beginPath()
    pen.moveTo(left, computerY(from))
    pen.bezierCurveTo(middle, computerY(from), middle, placeY(to), right, placeY(to))
  }
  for (const item of found) {
    pen.strokeStyle = item.level === 'high' ? HIGH : MEDIUM
    pen.lineWidth = item.selected ? 4 : 2
    pen.globalAlpha = state.selected && !item.selected ? 0.35 : 0.85
    curve(item.from, item.to)
    pen.stroke()
  }
  pen.globalAlpha = 1
  const moment = performance.now()
  state.dots = state.dots.filter((dot) => moment - dot.born < 900)
  for (const dot of state.dots) {
    const t = ease((moment - dot.born) / 900), u = 1 - t, middle = (left + right) / 2, a = computerY(dot.from), b = placeY(dot.to)
    const x = u ** 3 * left + 3 * u * u * t * middle + 3 * u * t * t * middle + t ** 3 * right
    const at = u ** 3 * a + 3 * u * u * t * a + 3 * u * t * t * b + t ** 3 * b
    const bad = found.find((item) => item.from === dot.from && item.to === dot.to)
    pen.fillStyle = bad ? (bad.level === 'high' ? HIGH : MEDIUM) : CALM
    pen.globalAlpha = bad ? 1 : 0.6
    pen.beginPath()
    pen.arc(x, at, bad ? 5 : 2.2, 0, 7)
    pen.fill()
    if (bad && t < 0.5) {
      pen.globalAlpha = 1 - 2 * t
      pen.strokeStyle = pen.fillStyle
      pen.lineWidth = 2
      pen.beginPath()
      pen.arc(left, a, 5 + 26 * t, 0, 7)
      pen.stroke()
    }
  }
  pen.globalAlpha = 1
  pen.textBaseline = 'middle'
  const label = (text, x, at, align, bad, room) => {
    pen.font = `${bad ? 700 : 400} ${bad ? 13 : 12}px Archivo, sans-serif`
    pen.textAlign = align
    pen.fillStyle = bad ? (bad.level === 'high' ? HIGH : MEDIUM) : INK
    let words = text
    while (words.length > 4 && pen.measureText(words).width > room) words = `${words.slice(0, -2)}…`
    pen.fillText(words, x, at)
  }
  flow.computers.forEach((entry, at) => {
    const bad = found.find((item) => item.from === at)
    label(entry.name, left - 12, computerY(at), 'right', bad, left - 20)
    pen.beginPath()
    pen.arc(left, computerY(at), bad ? 5 : 3, 0, 7)
    pen.fill()
  })
  flow.places.forEach((name, at) => {
    const bad = found.find((item) => item.to === at)
    label(name, right + 12, placeY(at), 'left', bad, width - right - 20)
    pen.beginPath()
    pen.arc(right, placeY(at), bad ? 5 : 3, 0, 7)
    pen.fill()
  })
  if (data.live && !state.dots.length && flow.marks.length && !still.matches) state.next = Math.max(0, flow.marks.length - 400)
}

/** Whether an address belongs to a /24 block such as 203.0.113.0/24, as the server groups them. */
function inBlock(address, block) {
  return block.endsWith('.0/24') && address.startsWith(block.slice(0, -4)) && !address.slice(block.length - 4).includes('.')
}

function drawHero() {
  const canvas = $('hero')
  if (!canvas.clientWidth) return
  const [pen, width, height] = surface(canvas)
  paper(pen, width, height)
  const person = [60, 78, 92, 120, 300, 322, 410, 424, 433, 447, 700, 742, 760, 1010, 1030, 1044, 1180, 1390, 1402, 1430, 1660, 1680, 1830]
  const shift = still.matches ? 0 : (performance.now() / 28) % 90
  const trace = (base, marks, sizes, colour, words) => {
    pen.strokeStyle = colour
    pen.lineWidth = 2
    pen.lineJoin = 'round'
    pen.beginPath()
    pen.moveTo(0, base)
    marks.forEach((x, index) => beat(pen, x, base, sizes(index), 4))
    pen.lineTo(width, base)
    pen.stroke()
    pen.font = '600 16px Archivo, sans-serif'
    pen.textBaseline = 'middle'
    pen.fillStyle = '#ffffff'
    pen.fillRect(28, base - 96, pen.measureText(words).width + 20, 26)
    pen.fillStyle = colour
    pen.fillText(words, 38, base - 82)
  }
  trace(118, person.filter((x) => x < width), (index) => 18 + (index * 37) % 42, INK, 'A person browsing')
  const marks = []
  for (let x = 90 - shift; x < width + 90; x += 90) marks.push(x)
  trace(248, marks, () => 54, HIGH, 'Malware calling home')
}

// --- the clock ---------------------------------------------------------------------------------------------------------

function jump(to) {
  state.clock = Math.min(state.data.end, Math.max(state.data.start, to))
  state.next = state.flow.marks.findIndex(([at]) => at > state.clock)
  if (state.next < 0) state.next = state.flow.marks.length
  state.dots = []
  paint()
}

let before = performance.now()
function frame(moment) {
  const passed = Math.min(0.1, (moment - before) / 1000)
  before = moment
  if (!$('start').hidden && !still.matches) drawHero()
  if (!$('work').hidden && state.data && state.flow) {
    const { data, flow } = state
    if (state.playing) {
      const ahead = state.clock + passed * (data.end - data.start) / Number($('speed').value)
      const waiting = data.steps.length < data.planned && ahead > (data.steps.at(-2)?.time ?? data.start)
      if (!waiting) state.clock = Math.min(data.end, ahead)
      if (state.clock >= data.end) state.playing = false
      paint(!state.playing)
    }
    const until = data.live ? state.next + 3 : Infinity
    while (state.next < flow.marks.length && (data.live ? state.next < until : flow.marks[state.next][0] <= state.clock)) {
      const [, from, to] = flow.marks[state.next++]
      if (state.dots.length < 420 && !still.matches && (state.playing || data.live)) state.dots.push({ born: moment, from, to })
    }
    drawNet(step())
  }
  requestAnimationFrame(frame)
}

// --- controls ----------------------------------------------------------------------------------------------------------

function toggle() {
  if (state.clock >= state.data.end - 1) jump(state.data.start)
  state.playing = !state.playing
  paint(true)
}

$('play').addEventListener('click', toggle)
$('seek').addEventListener('input', () => {
  state.playing = false
  jump(state.data.start + (state.data.end - state.data.start) * $('seek').value / 1000)
  paint(true)
})
$('demo').addEventListener('click', () => act(async () => {
  state.autoplay = true
  await ask('/api/demo', {})
}))
$('again').addEventListener('click', () => act(() => ask('/api/close', {})))
$('open').addEventListener('click', () => $('files').click())
$('files').addEventListener('change', () => send($('files').files))
$('follow').addEventListener('submit', (event) => {
  event.preventDefault()
  act(() => ask('/api/watch', { folder: $('folder').value }))
})

function send(files) {
  if (!files.length) return
  const form = new FormData()
  for (const file of files) form.append('files', file)
  show('reading')
  act(() => ask('/api/open', form)).then(() => { $('files').value = '' ; if (!state.data && !$('message').hidden) show('start') })
}

addEventListener('dragover', (event) => { event.preventDefault(); document.body.classList.add('dropping') })
addEventListener('dragleave', (event) => { if (!event.relatedTarget) document.body.classList.remove('dropping') })
addEventListener('drop', (event) => { event.preventDefault(); document.body.classList.remove('dropping'); send(event.dataTransfer.files) })
addEventListener('resize', () => { drawHero(); paint(true) })
addEventListener('keydown', (event) => {
  if (event.key === ' ' && state.data && !state.data.live && ['BODY', 'ASIDE'].includes(document.activeElement.tagName)) { event.preventDefault(); toggle() }
})

document.fonts.ready.then(() => { drawHero(); paint(true) })
refresh().catch((error) => say(error.message))
requestAnimationFrame(frame)
