const { GameDig } = require('gamedig');
const { assertPublicOutboundHost, validatePublicOutboundHostSync } = require('./outbound-host-guard');

const GAME_TYPE_MAP = {
  fivem: 'fivem',
  minecraft: 'minecraft',
  rust: 'rust',
  valve: 'valve',
  ark: 'arkse',
  valheim: 'valheim'
};

const GAME_TYPE_LABELS = {
  fivem: 'FiveM / RedM',
  minecraft: 'Minecraft',
  rust: 'Rust',
  valve: 'Source / GMod / CS',
  ark: 'ARK',
  valheim: 'Valheim'
};

function normalizeGameType(type) {
  return Object.prototype.hasOwnProperty.call(GAME_TYPE_MAP, type) ? type : 'fivem';
}

function getGamedigType(type) {
  return GAME_TYPE_MAP[normalizeGameType(type)] || 'fivem';
}

function supportsPlayerCount(type) {
  return ['fivem', 'minecraft', 'rust', 'valve', 'ark', 'valheim'].includes(normalizeGameType(type));
}

async function queryGameServer(project) {
  const host = (project.game_server_host || '').trim();
  const port = Number(project.game_server_port);
  const queryPort = project.game_server_query_port ? Number(project.game_server_query_port) : null;

  if (!host || !Number.isFinite(port) || port <= 0) {
    return { ok: false, error: 'Server nicht konfiguriert.', playerCountSupported: false };
  }

  try {
    await assertPublicOutboundHost(host);
  } catch (hostErr) {
    return {
      ok: false,
      error: hostErr.message || 'Server-Host ist nicht erlaubt.',
      playerCountSupported: supportsPlayerCount(project.game_server_type),
      gameType: normalizeGameType(project.game_server_type),
      queriedAt: new Date().toISOString()
    };
  }

  const options = {
    type: getGamedigType(project.game_server_type),
    host,
    port: queryPort && queryPort > 0 ? queryPort : port
  };

  try {
    const state = await GameDig.query(options);
    const maxPlayers = state.maxplayers ?? state.maxPlayers ?? null;
    const players = Array.isArray(state.players) ? state.players : [];
    const numPlayers = state.numplayers ?? players.length;
    return {
      ok: true,
      online: true,
      name: state.name || null,
      map: state.map || null,
      players: numPlayers,
      maxPlayers,
      playerCountSupported: supportsPlayerCount(project.game_server_type),
      playerList: players.slice(0, 50).map(player => ({ name: player.name || 'Unbekannt' })),
      ping: state.ping || null,
      gameType: normalizeGameType(project.game_server_type),
      queriedAt: new Date().toISOString()
    };
  } catch (err) {
    return {
      ok: true,
      online: false,
      players: 0,
      maxPlayers: null,
      playerCountSupported: supportsPlayerCount(project.game_server_type),
      error: err.message || 'Server nicht erreichbar',
      gameType: normalizeGameType(project.game_server_type),
      queriedAt: new Date().toISOString()
    };
  }
}

module.exports = {
  queryGameServer,
  normalizeGameType,
  GAME_TYPE_LABELS,
  supportsPlayerCount,
  validatePublicOutboundHostSync
};
