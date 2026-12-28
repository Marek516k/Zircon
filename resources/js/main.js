if (typeof NL_PORT !== "undefined" && typeof NL_TOKEN !== "undefined") {
    Neutralino.init();
    Neutralino.events.on("windowClose", () => {
        Neutralino.app.exit();
    });
}

const API_URL_KEY = "zircon.apiUrl";
const TOKEN_KEY = "zircon.accessToken";
const USER_KEY = "zircon.user";
const savedApiUrl = localStorage.getItem(API_URL_KEY) || "";
let apiUrl = "";
try {
    apiUrl = normalizeServerUrl(savedApiUrl);
} catch (error) {
    if (savedApiUrl) {
        console.error("Refusing to use an unsafe chat server URL.", error);
        localStorage.removeItem(TOKEN_KEY);
        localStorage.removeItem(USER_KEY);
    }
}
const accessToken = localStorage.getItem(TOKEN_KEY);
const serverList = document.getElementById("server-list");
const channelList = document.getElementById("channel-list");
const serverName = document.getElementById("server-name");
const channelHeading = document.getElementById("channel-heading");
const connectionStatus = document.getElementById("connection-status");
const messageList = document.getElementById("message-list");
const loadOlderMessagesButton = document.getElementById("load-older-messages");
const messageSearchForm = document.getElementById("message-search-form");
const messageSearchInput = document.getElementById("message-search-input");
const messageSearchStatus = document.getElementById("message-search-status");
const clearMessageSearchButton =
    document.getElementById("clear-message-search");
const messageForm = document.getElementById("message-form");
const messageInput = document.getElementById("message-input");
const messageWarning = document.getElementById("message-warning");
const attachmentInput = document.getElementById("attachment-input");
const attachmentName = document.getElementById("attachment-name");
const sendButton = document.getElementById("send-button");
const chatNotice = document.getElementById("chat-notice");
const noticeTimer = { id: null };
const state = {
    user: null,
    servers: [],
    channels: [],
    selectedServer: null,
    selectedChannel: null,
    websocket: null,
    reconnectTimer: null,
    selectionVersion: 0,
    maxFileSizeMb: 10,
    messageWordLimit: 500,
    profile: {
        nickname: "",
        avatar_data: null,
        theme: "light",
        accent_color: "green",
        message_density: "comfortable",
        highlight_tags: true,
        notifications_enabled: false
    },
        messages: new Map(),
        historyHasMore: false,
        historyLoading: false,
        searchActive: false
};

if (!apiUrl || !accessToken) {
    window.location.replace("index.html");
} else {
    try {
        state.user = JSON.parse(localStorage.getItem(USER_KEY) || "null");
    } catch (error) {
        console.error("Could not read the saved Zircon account.", error);
    }

    renderAccountProfile();
    void startApp();
}

function showNotice(message) {
    chatNotice.textContent = message;
    clearTimeout(noticeTimer.id);
    if (message) {
        noticeTimer.id = setTimeout(() => {
            chatNotice.textContent = "";
        }, 6000);
    }
}

async function authorizedFetch(path, options = {}) {
    let response;
    try {
        response = await fetch(`${apiUrl}/api${path}`, {
            ...options,
            headers: {
                Authorization: `Bearer ${accessToken}`,
                ...(options.body && !(options.body instanceof FormData) ?
                    { "Content-Type": "application/json" } :
                    {}),
                ...options.headers
            }
        });
    } catch (error) {
        throw new Error("Could not reach the chat server. Check your connection.");
    }

    if (response.status === 401) {
        localStorage.removeItem(TOKEN_KEY);
        localStorage.removeItem(USER_KEY);
        window.location.replace("index.html");
        throw new Error("Your session expired. Please sign in again.");
    }
    if (!response.ok) {
        let data;
        try {
            data = await response.json();
        } catch (error) {
            data = null;
        }
        throw new Error(
            typeof data === "object" && data !== null && typeof data.detail === "string" ?
            data.detail :
            "The request failed."
        );
    }
    return response;
}

async function apiRequest(path, options = {}) {
    const response = await authorizedFetch(path, options);
    let data;
    try {
        data = await response.json();
    } catch (error) {
        data = null;
    }
    return data;
}

async function startApp() {
    try {
        const [settings, servers, profile] = await Promise.all([
            apiRequest("/settings"),
            apiRequest("/servers"),
            apiRequest("/me/settings")
        ]);
        state.maxFileSizeMb = settings.max_file_size_mb;
        state.messageWordLimit = settings.message_word_limit;
        updateMessageWarning();
        state.servers = servers;
        state.profile = profile;
        applyTheme();
        renderAccountProfile();
        renderServers();
        if (state.servers.length) {
            await selectServer(state.servers[0]);
        } else {
            serverName.textContent = "Your servers";
            setEmptyState("Add a server or join one using an invite code.");
            connectionStatus.textContent = "Create or join a chat server to get started.";
        }
    } catch (error) {
        connectionStatus.textContent = "Could not connect.";
        showNotice(error.message);
    }
}

async function refreshServers(deletedServerId) {
    try {
        const servers = await apiRequest("/servers");
        const selectedServerId = state.selectedServer && state.selectedServer.id;
        state.servers = servers;
        if (selectedServerId && selectedServerId !== deletedServerId) {
            state.selectedServer =
                servers.find((server) => server.id === selectedServerId) || null;
        }
        updateServerControls();
        if (state.selectedServer && state.selectedServer.id === deletedServerId) {
            state.selectedServer = null;
            state.selectedChannel = null;
            state.channels = [];
            disconnectWebSocket();
            updateServerControls();
            state.messages.clear();
            renderServers();
            channelList.replaceChildren();
            serverName.textContent = "Your servers";
            channelHeading.textContent = "Choose a channel";
            connectionStatus.textContent = "Loading...";
            setEmptyState("Choose a server to see its channels.");
            if (servers.length) {
                await selectServer(servers[0]);
            } else {
                setEmptyState("Add a server or join one using an invite code.");
                connectionStatus.textContent =
                    "Create or join a chat server to get started.";
            }
        } else {
            renderServers();
        }
    } catch (error) {
        showNotice(error.message);
    }
}

async function refreshChannels() {
    if (!state.selectedServer) {
        return;
    }
    const serverId = state.selectedServer.id;
    const selectedChannelName = state.selectedChannel && state.selectedChannel.name;
    try {
        const channels = await apiRequest(`/servers/${serverId}/channels`);
        if (!state.selectedServer || state.selectedServer.id !== serverId) {
            return;
        }
        state.channels = channels;
        renderChannels(channels);
        const selectedChannel = channels.find(
            (channel) => channel.name === selectedChannelName
        );
        if (selectedChannel) {
            await selectChannel(selectedChannel);
        } else if (channels.length) {
            await selectChannel(channels[0]);
        } else {
            state.selectedChannel = null;
            disconnectWebSocket();
            state.messages.clear();
            messageInput.disabled = true;
            attachmentInput.disabled = true;
            sendButton.disabled = true;
            channelHeading.textContent = "Choose a channel";
            connectionStatus.textContent = "Create a channel to start chatting.";
            setEmptyState("Create a channel to start chatting.");
        }
    } catch (error) {
        showNotice(error.message);
    }
}

function displayName(username, nickname) {
    return nickname || username;
}

function renderAvatar(element, imageData, fallbackName) {
    element.replaceChildren();
    if (imageData) {
        const image = document.createElement("img");
        image.src = imageData;
        image.alt = "";
        image.setAttribute("aria-hidden", "true");
        element.append(image);
    } else {
        element.textContent = (fallbackName || "?").slice(0, 1).toUpperCase();
    }
}

function renderAccountProfile() {
    const username = state.user && state.user.username || "Signed in";
    const name = displayName(username, state.profile.nickname);
    document.getElementById("account-name").textContent = name;
    renderAvatar(
        document.getElementById("account-avatar"),
        state.profile.avatar_data,
        username
    );
    const previewName = document.getElementById("profile-name-preview");
    const previewAvatar = document.getElementById("profile-avatar-preview");
    if (previewName && previewAvatar) {
        previewName.textContent = name;
        renderAvatar(previewAvatar, state.profile.avatar_data, username);
    }
}

function applyTheme() {
    document.body.dataset.theme = state.profile.theme;
    document.body.dataset.accent = state.profile.accent_color;
    document.body.dataset.messageDensity = state.profile.message_density;
}

function renderServers() {
    serverList.replaceChildren();
    for (const server of state.servers) {
        const button = document.createElement("button");
        button.type = "button";
        button.className = "server-button";
        button.textContent = server.name.slice(0, 2).toUpperCase();
        button.title = server.name;
        button.setAttribute("aria-label", server.name);
        button.setAttribute(
            "aria-pressed",
            String(state.selectedServer && state.selectedServer.id === server.id)
        );
        button.addEventListener("click", () => void selectServer(server));
        serverList.append(button);
    }
}

function updateServerControls() {
    const isOwner = Boolean(
        state.selectedServer &&
        state.user &&
        state.selectedServer.owner_id === state.user.id
    );
    document.getElementById("manage-server").hidden = !isOwner;
    document.getElementById("open-channel-dialog").disabled = !isOwner;
}

async function selectServer(server) {
    state.selectedServer = server;
    state.selectedChannel = null;
    state.selectionVersion++;
    disconnectWebSocket();
    state.messages.clear();
    state.historyHasMore = false;
    state.searchActive = false;
    messageSearchInput.value = "";
    messageSearchInput.disabled = false;
    messageSearchStatus.textContent = "";
    updateHistoryControls();
    serverName.textContent = server.name;
    channelHeading.textContent = "Choose a channel";
    connectionStatus.textContent = "Loading channels...";
    messageInput.disabled = true;
    attachmentInput.disabled = true;
    sendButton.disabled = true;
    updateServerControls();
    renderServers();
    channelList.replaceChildren();
    setEmptyState("Choose a channel to see its messages.");

    try {
        const channels = await apiRequest(`/servers/${server.id}/channels`);
        if (state.selectedServer && state.selectedServer.id !== server.id) {
            return;
        }
        state.channels = channels;
        renderChannels(channels);
        if (channels.length) {
            await selectChannel(channels[0]);
        } else {
            connectionStatus.textContent = "Create a channel to start chatting.";
        }
    } catch (error) {
        connectionStatus.textContent = "Could not load channels.";
        showNotice(error.message);
    }
}

function renderChannels(channels) {
    channelList.replaceChildren();
    for (const channel of channels) {
        const button = document.createElement("button");
        button.type = "button";
        button.className = "channel-button";
        button.textContent = `#  ${channel.name}`;
        button.dataset.channelId = String(channel.id);
        button.setAttribute(
            "aria-pressed",
            String(state.selectedChannel && state.selectedChannel.id === channel.id)
        );
        button.addEventListener("click", () => void selectChannel(channel));
        channelList.append(button);
    }
}

async function selectChannel(channel) {
    const version = ++state.selectionVersion;
    state.selectedChannel = channel;
    disconnectWebSocket();
    state.messages.clear();
    state.historyHasMore = false;
    state.searchActive = false;
    state.historyLoading = false;
    messageSearchInput.value = "";
    messageSearchInput.disabled = false;
    messageSearchStatus.textContent = "";
    updateHistoryControls();
    renderChannels(state.channels);
    channelHeading.textContent = `# ${channel.name}`;
    connectionStatus.textContent = "Loading messages...";
    messageInput.disabled = false;
    attachmentInput.disabled = false;
    sendButton.disabled = false;
    messageInput.placeholder = `Message #${channel.name}`;
    setEmptyState("No messages yet. Start the conversation.");

    try {
        const messages = await apiRequest(
            `/servers/${state.selectedServer.id}/channels/${channel.id}/messages?limit=50`
        );
        if (version !== state.selectionVersion) {
            return;
        }
        for (const message of messages) {
            state.messages.set(message.id, message);
        }
        state.historyHasMore = messages.length === 50;
        updateHistoryControls();
        renderMessages();
        connectionStatus.textContent = "Connecting to chat...";
        connectWebSocket(state.selectedServer.id, channel.id);
    } catch (error) {
        if (version === state.selectionVersion) {
            connectionStatus.textContent = "Could not load messages.";
            showNotice(error.message);
        }
    }
}

function updateHistoryControls() {
    loadOlderMessagesButton.hidden =
        !state.selectedChannel || !state.historyHasMore || state.searchActive;
    loadOlderMessagesButton.disabled = state.historyLoading;
    clearMessageSearchButton.hidden = !state.searchActive;
    messageSearchInput.disabled = !state.selectedChannel;
    const searchButton = messageSearchForm.querySelector('button[type="submit"]');
    searchButton.disabled = !state.selectedChannel;
}

async function loadOlderMessages() {
    if (!state.selectedServer || !state.selectedChannel ||
        !state.historyHasMore || state.historyLoading || state.searchActive) {
        return;
    }
    const serverId = state.selectedServer.id;
    const channelId = state.selectedChannel.id;
    const version = state.selectionVersion;
    let oldestMessageId = Infinity;
    for (const messageId of state.messages.keys()) {
        oldestMessageId = Math.min(oldestMessageId, messageId);
    }
    if (!Number.isFinite(oldestMessageId)) {
        state.historyHasMore = false;
        updateHistoryControls();
        return;
    }
    const previousHeight = messageList.scrollHeight;
    const previousTop = messageList.scrollTop;
    state.historyLoading = true;
    updateHistoryControls();
    try {
        const messages = await apiRequest(
            `/servers/${serverId}/channels/${channelId}/messages` +
            `?limit=50&before_id=${oldestMessageId}`
        );
        if (version !== state.selectionVersion) {
            return;
        }
        for (const message of messages) {
            state.messages.set(message.id, message);
        }
        state.historyHasMore = messages.length === 50;
        renderMessages();
        messageList.scrollTop =
            previousTop + messageList.scrollHeight - previousHeight;
    } catch (error) {
        showNotice(error.message);
    } finally {
        if (version === state.selectionVersion) {
            state.historyLoading = false;
            updateHistoryControls();
        }
    }
}

function setEmptyState(message) {
    messageList.replaceChildren();
    const emptyState = document.createElement("p");
    emptyState.className = "empty-state";
    emptyState.textContent = message;
    messageList.append(emptyState);
}

function renderMessages() {
    const shouldScroll = messageList.scrollHeight - messageList.scrollTop -
        messageList.clientHeight < 80;
    const serverId = state.selectedServer && state.selectedServer.id;
    const messages = Array.from(state.messages.values())
        .sort((left, right) => left.id - right.id);
    messageList.replaceChildren();

    if (!messages.length) {
        setEmptyState("No messages yet. Start the conversation.");
        return;
    }
    let previousMessage = null;
    let article = null;
    for (const message of messages) {
        if (!previousMessage || !sameAuthorAndMinute(previousMessage, message)) {
            article = document.createElement("article");
            article.className = "message";
            const header = document.createElement("div");
            header.className = "message-meta";
            const author = document.createElement("strong");
            author.textContent = displayName(
                message.author_username,
                message.author_nickname
            );
            const avatar = document.createElement("span");
            avatar.className = "message-avatar";
            renderAvatar(avatar, message.author_avatar_data, message.author_username);
            const time = document.createElement("time");
            time.dateTime = message.created_at;
            const date = new Date(message.created_at);
            time.textContent = Number.isNaN(date.getTime()) ?
                "" :
                date.toLocaleString([], { dateStyle: "short", timeStyle: "short" });
            header.append(avatar, author, time);
            article.append(header);
            messageList.append(article);
        }
        if (message.content) {
            const content = document.createElement("p");
            if (state.profile.highlight_tags) {
                appendHighlightedTags(content, message.content);
            } else {
                content.textContent = message.content;
            }
            article.append(content);
        }
        if (message.file_name) {
            const attachment = document.createElement("button");
            attachment.type = "button";
            attachment.className = "attachment-link";
            attachment.textContent =
                `Download ${message.file_name} (${formatFileSize(message.file_size)})`;
            attachment.addEventListener("click", () => {
                void downloadAttachment(message, serverId)
                    .catch((error) => showNotice(error.message));
            });
            article.append(attachment);
        }
        previousMessage = message;
    }
    if (shouldScroll) {
        messageList.scrollTop = messageList.scrollHeight;
    }
}

function sameAuthorAndMinute(left, right) {
    if (left.author_id !== right.author_id) {
        return false;
    }
    const leftDate = new Date(left.created_at);
    const rightDate = new Date(right.created_at);
    return !Number.isNaN(leftDate.getTime()) &&
        !Number.isNaN(rightDate.getTime()) &&
        leftDate.getFullYear() === rightDate.getFullYear() &&
        leftDate.getMonth() === rightDate.getMonth() &&
        leftDate.getDate() === rightDate.getDate() &&
        leftDate.getHours() === rightDate.getHours() &&
        leftDate.getMinutes() === rightDate.getMinutes();
}

function countWords(content) {
    const trimmed = content.trim();
    return trimmed ? trimmed.split(/\s+/).length : 0;
}

function updateMessageWarning() {
    if (!Number.isInteger(state.messageWordLimit) || state.messageWordLimit < 1) {
        messageWarning.textContent =
            "The chat server's message word limit could not be loaded.";
        return;
    }
    const wordCount = countWords(messageInput.value);
    messageWarning.textContent = wordCount > state.messageWordLimit ?
        `This message has ${wordCount} words; the limit is ${state.messageWordLimit}.` :
        "";
}

function appendHighlightedTags(element, text) {
    const tagPattern = /(^|[^A-Za-z0-9_])(@[A-Za-z0-9_-]{1,32})/g;
    let previousEnd = 0;
    let match;
    while ((match = tagPattern.exec(text)) !== null) {
        const tagStart = match.index + match[1].length;
        element.append(document.createTextNode(text.slice(previousEnd, tagStart)));
        const tag = document.createElement("span");
        tag.className = "message-tag";
        tag.textContent = match[2];
        element.append(tag);
        previousEnd = tagPattern.lastIndex;
    }
    element.append(document.createTextNode(text.slice(previousEnd)));
}

function isMentioned(content) {
    const names = [
        state.user && state.user.username,
        state.profile.nickname
    ].filter(Boolean);
    return names.some((name) => {
        const escapedName = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        return new RegExp(
            `(^|[^A-Za-z0-9_])@${escapedName}(?![A-Za-z0-9_-])`,
            "i"
        ).test(content);
    });
}

function notifyForMessage(message) {
    if (!state.profile.notifications_enabled ||
        !document.hidden ||
        !message.content ||
        message.author_id === (state.user && state.user.id) ||
        !isMentioned(message.content)) {
        return;
    }
    if (typeof Notification === "undefined" || Notification.permission !== "granted") {
        return;
    }
    const notification = new Notification(
        `${displayName(message.author_username, message.author_nickname)} mentioned you`,
        {
            body: message.content.slice(0, 180),
            tag: `zircon-message-${message.id}`
        }
    );
    notification.addEventListener("click", () => {
        window.focus();
        notification.close();
    });
}

function formatFileSize(bytes) {
    if (bytes < 1024) {
        return `${bytes} bytes`;
    }
    if (bytes < 1024 * 1024) {
        return `${(bytes / 1024).toFixed(1)} KB`;
    }
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

async function downloadAttachment(message, serverId) {
    const path =
        `/servers/${serverId}` +
        `/channels/${message.channel_id}/messages/${message.id}/file`;
    const response = await authorizedFetch(path);
    const objectUrl = URL.createObjectURL(await response.blob());
    const link = document.createElement("a");
    link.href = objectUrl;
    link.download = message.file_name;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
}

function connectWebSocket(serverId, channelId) {
    if (state.reconnectTimer !== null) {
        clearTimeout(state.reconnectTimer);
        state.reconnectTimer = null;
    }
    const websocketUrl = new URL(apiUrl);
    websocketUrl.protocol = websocketUrl.protocol === "https:" ? "wss:" : "ws:";
    websocketUrl.pathname =
        `${websocketUrl.pathname.replace(/\/+$/, "")}/api/servers/${serverId}/channels/${channelId}/ws`;
    websocketUrl.search = "";
    websocketUrl.hash = "";

    let websocket;
    try {
        websocket = new WebSocket(websocketUrl);
    } catch (error) {
        connectionStatus.textContent = "Could not connect to chat.";
        showNotice("Check that the chat server supports WebSocket connections.");
        return;
    }
    state.websocket = websocket;

    websocket.addEventListener("open", () => {
        if (state.websocket !== websocket) {
            return;
        }
        connectionStatus.textContent = "Authenticating...";
        websocket.send(JSON.stringify({ type: "authenticate", token: accessToken }));
    });

    websocket.addEventListener("message", (event) => {
        if (state.websocket !== websocket) {
            return;
        }
        let payload;
        try {
            payload = JSON.parse(event.data);
        } catch (error) {
            showNotice("The chat server sent an unreadable response.");
            return;
        }
        if (payload.type === "ready") {
            connectionStatus.textContent = "Connected";
            void refreshMessageHistory(serverId, channelId);
        } else if (payload.type === "message" && payload.message) {
            if (!state.searchActive) {
                state.messages.set(payload.message.id, payload.message);
                renderMessages();
            }
            notifyForMessage(payload.message);
        } else if (payload.type === "data_restored") {
            state.websocket = null;
            websocket.close(4404, "The server database was restored.");
            window.location.reload();
        } else if (payload.type === "server_deleted") {
            websocket.close(4404, "This chat server was deleted.");
            void refreshServers(serverId);
        } else if (payload.type === "channel_deleted") {
            websocket.close(4404, "This channel was deleted.");
            void refreshChannels();
        } else if (payload.type === "channels_changed") {
            state.websocket = null;
            websocket.close(4404, "The channel list changed.");
            void refreshChannels();
        } else if (payload.type === "membership_removed") {
            state.websocket = null;
            websocket.close(4403, "You are no longer a member.");
            void refreshServers(serverId);
        } else if (payload.type === "server_updated") {
            void refreshServers();
        } else if (payload.type === "error") {
            showNotice(payload.detail || "The chat server rejected that message.");
        }
    });

    websocket.addEventListener("close", (event) => {
        if (state.websocket !== websocket) {
            return;
        }
        state.websocket = null;
        if (event.code === 4401 || event.code === 4403 || event.code === 4404) {
            connectionStatus.textContent = "Could not join this chat.";
            showNotice(event.reason || "The chat server rejected the connection.");
            return;
        }
        connectionStatus.textContent = "Disconnected. Reconnecting...";
        state.reconnectTimer = setTimeout(() => {
            if (state.selectedServer && state.selectedServer.id === serverId &&
                state.selectedChannel && state.selectedChannel.id === channelId) {
                connectWebSocket(serverId, channelId);
            }
        }, 2000);
    });
}

async function refreshMessageHistory(serverId, channelId) {
    try {
        const messages = await apiRequest(
            `/servers/${serverId}/channels/${channelId}/messages`
        );
        if (state.selectedServer && state.selectedServer.id !== serverId ||
            state.selectedChannel && state.selectedChannel.id !== channelId) {
            return;
        }
        if (state.searchActive) {
            return;
        }
        for (const message of messages) {
            state.messages.set(message.id, message);
        }
        state.historyHasMore = messages.length === 50;
        updateHistoryControls();
        renderMessages();
    } catch (error) {
        showNotice(error.message);
    }
}

messageSearchForm.addEventListener("submit", async(event) => {
    event.preventDefault();
    if (!state.selectedServer || !state.selectedChannel) {
        return;
    }
    const query = messageSearchInput.value.trim();
    if (!query) {
        messageSearchStatus.textContent = "Enter a search term.";
        return;
    }
    const serverId = state.selectedServer.id;
    const channelId = state.selectedChannel.id;
    const version = state.selectionVersion;
    const searchButton = messageSearchForm.querySelector('button[type="submit"]');
    searchButton.disabled = true;
    messageSearchStatus.textContent = "Searching...";
    try {
        const messages = await apiRequest(
            `/servers/${serverId}/channels/${channelId}/messages/search` +
            `?q=${encodeURIComponent(query)}`
        );
        if (version !== state.selectionVersion) {
            return;
        }
        state.searchActive = true;
        state.historyHasMore = false;
        state.messages.clear();
        for (const message of messages) {
            state.messages.set(message.id, message);
        }
        messageSearchStatus.textContent =
            `${messages.length} result${messages.length === 1 ? "" : "s"}.`;
        updateHistoryControls();
        renderMessages();
    } catch (error) {
        messageSearchStatus.textContent = error.message;
    } finally {
        if (version === state.selectionVersion) {
            updateHistoryControls();
        }
    }
});

clearMessageSearchButton.addEventListener("click", () => {
    if (state.selectedChannel) {
        void selectChannel(state.selectedChannel);
    }
});

loadOlderMessagesButton.addEventListener("click", () => {
    void loadOlderMessages();
});

function disconnectWebSocket() {
    if (state.reconnectTimer !== null) {
        clearTimeout(state.reconnectTimer);
        state.reconnectTimer = null;
    }
    if (state.websocket) {
        const websocket = state.websocket;
        state.websocket = null;
        websocket.close();
    }
}

messageForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const content = messageInput.value.trim();
    const file = attachmentInput.files[0];
    if (Number.isInteger(state.messageWordLimit) &&
        countWords(content) > state.messageWordLimit) {
        updateMessageWarning();
        return;
    }
    if (file) {
        if (!state.selectedServer || !state.selectedChannel) {
            showNotice("Choose a channel before sending a file.");
            return;
        }
        const serverId = state.selectedServer.id;
        const channelId = state.selectedChannel.id;
        const formData = new FormData();
        formData.append("file", file);
        formData.append("content", content);
        sendButton.disabled = true;
        attachmentInput.disabled = true;
        try {
            const settings = await apiRequest("/settings");
            state.maxFileSizeMb = settings.max_file_size_mb;
            if (file.size > state.maxFileSizeMb * 1024 * 1024) {
                showNotice(`Files cannot exceed ${state.maxFileSizeMb} MB.`);
                return;
            }
            const message = await apiRequest(
                `/servers/${serverId}/channels/${channelId}/files`,
                { method: "POST", body: formData }
            );
            if (state.selectedServer && state.selectedServer.id === serverId &&
                state.selectedChannel && state.selectedChannel.id === channelId) {
                state.messages.set(message.id, message);
                renderMessages();
            }
            messageInput.value = "";
            attachmentInput.value = "";
            attachmentName.textContent = "";
        } catch (error) {
            showNotice(error.message);
        } finally {
            sendButton.disabled = !state.selectedChannel;
            attachmentInput.disabled = !state.selectedChannel;
        }
        return;
    }
    if (!content || state.websocket && state.websocket.readyState !== WebSocket.OPEN) {
        if (content) {
            showNotice("Wait for the chat connection before sending a message.");
        }
        return;
    }
    state.websocket.send(JSON.stringify({ content }));
    messageInput.value = "";
    updateMessageWarning();
});

messageInput.addEventListener("input", updateMessageWarning);

attachmentInput.addEventListener("change", () => {
    const file = attachmentInput.files[0];
    attachmentName.textContent = file ? file.name : "";
});

document.getElementById("open-server-dialog").addEventListener("click", () => {
    document.getElementById("server-dialog").showModal();
});

document.getElementById("open-channel-dialog").addEventListener("click", () => {
    document.getElementById("channel-dialog").showModal();
});

for (const closeButton of document.querySelectorAll("[data-close-dialog]")) {
    closeButton.addEventListener("click", () => closeButton.closest("dialog").close());
}

document.getElementById("create-server-form").addEventListener("submit", async(event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const button = form.querySelector('button[type="submit"]');
    const message = document.getElementById("create-server-message");
    button.disabled = true;
    message.textContent = "";
    try {
        const server = await apiRequest("/servers", {
            method: "POST",
            body: JSON.stringify({ name: form.elements.name.value.trim() })
        });
        state.servers.push(server);
        renderServers();
        await selectServer(server);
        form.reset();
        document.getElementById("server-dialog").close();
        showNotice(`Server created. Share this invite code: ${server.invite_code}`);
    } catch (error) {
        message.textContent = error.message;
    } finally {
        button.disabled = false;
    }
});

document.getElementById("join-server-form").addEventListener("submit", async(event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const button = form.querySelector('button[type="submit"]');
    const message = document.getElementById("join-server-message");
    button.disabled = true;
    message.textContent = "";
    try {
        const server = await apiRequest("/servers/join", {
            method: "POST",
            body: JSON.stringify({ invite_code: form.elements.invite_code.value.trim() })
        });
        state.servers = await apiRequest("/servers");
        renderServers();
        await selectServer(server);
        form.reset();
        document.getElementById("server-dialog").close();
    } catch (error) {
        message.textContent = error.message;
    } finally {
        button.disabled = false;
    }
});

document.getElementById("create-channel-form").addEventListener("submit", async(event) => {
    event.preventDefault();
    if (!state.selectedServer) {
        return;
    }
    const serverId = state.selectedServer.id;
    const form = event.currentTarget;
    const button = form.querySelector('button[type="submit"]');
    const message = document.getElementById("create-channel-message");
    button.disabled = true;
    message.textContent = "";
    try {
        const channel = await apiRequest(
            `/servers/${serverId}/channels`, {
                method: "POST",
                body: JSON.stringify({ name: form.elements.name.value.trim() })
            }
        );
        if (state.selectedServer && state.selectedServer.id === serverId) {
            state.channels = [...state.channels, channel].sort(
                (left, right) => left.id - right.id
            );
            renderChannels(state.channels);
        }
        form.reset();
        document.getElementById("channel-dialog").close();
        if (state.selectedServer && state.selectedServer.id === serverId) {
            await selectChannel(channel);
        }
    } catch (error) {
        message.textContent = error.message;
    } finally {
        button.disabled = false;
    }
});

const serverManagementDialog =
    document.getElementById("server-management-dialog");
const inviteCodeInput = document.getElementById("server-invite-code");
const inviteMessage = document.getElementById("invite-message");
const memberMessage = document.getElementById("member-message");
const channelManagementMessage =
    document.getElementById("channel-management-message");

document.getElementById("manage-server").addEventListener("click", () => {
    void loadServerManagement();
});

async function loadServerManagement() {
    if (!state.selectedServer) {
        return;
    }
    const serverId = state.selectedServer.id;
    inviteMessage.textContent = "";
    memberMessage.textContent = "";
    channelManagementMessage.textContent = "";
    try {
        const [invite, members, channels] = await Promise.all([
            apiRequest(`/servers/${serverId}/invite`),
            apiRequest(`/servers/${serverId}/members`),
            apiRequest(`/servers/${serverId}/channels`)
        ]);
        if (!state.selectedServer || state.selectedServer.id !== serverId) {
            return;
        }
        inviteCodeInput.value = invite.invite_code;
        renderServerMembers(members, state.selectedServer);
        renderManagedChannels(channels, serverId);
        if (!serverManagementDialog.open) {
            serverManagementDialog.showModal();
        }
    } catch (error) {
        showNotice(error.message);
    }
}

function renderServerMembers(members, server) {
    const memberList = document.getElementById("server-members");
    const ownerSelect = document.getElementById("transfer-owner");
    memberList.replaceChildren();
    ownerSelect.replaceChildren();
    for (const member of members) {
        const row = document.createElement("div");
        row.className = "management-row";
        const name = document.createElement("span");
        name.textContent = `${displayName(member.username, member.nickname)}${
            member.id === server.owner_id ? " (owner)" : ""
        }`;
        row.append(name);
        if (member.id !== server.owner_id) {
            const removeButton = document.createElement("button");
            removeButton.type = "button";
            removeButton.textContent = "Remove";
            removeButton.addEventListener("click", () => {
                void removeServerMember(server.id, member);
            });
            row.append(removeButton);

            const option = document.createElement("option");
            option.value = String(member.id);
            option.textContent = member.username;
            ownerSelect.append(option);
        }
        memberList.append(row);
    }
    document.getElementById("transfer-ownership").disabled =
        ownerSelect.options.length === 0;
}

function renderManagedChannels(channels, serverId) {
    const channelList = document.getElementById("server-channels");
    channelList.replaceChildren();
    for (const channel of channels) {
        const row = document.createElement("div");
        row.className = "management-row";
        const name = document.createElement("span");
        name.textContent = `# ${channel.name}`;
        const deleteButton = document.createElement("button");
        deleteButton.type = "button";
        deleteButton.textContent = "Delete";
        deleteButton.addEventListener("click", () => {
            void deleteServerChannel(serverId, channel);
        });
        row.append(name, deleteButton);
        channelList.append(row);
    }
}

async function removeServerMember(serverId, member) {
    if (!window.confirm(`Remove ${member.username} from this server?`)) {
        return;
    }
    try {
        await authorizedFetch(
            `/servers/${serverId}/members/${member.id}`,
            { method: "DELETE" }
        );
        await loadServerManagement();
        memberMessage.textContent = `${member.username} was removed.`;
    } catch (error) {
        memberMessage.textContent = error.message;
    }
}

async function deleteServerChannel(serverId, channel) {
    if (!window.confirm(`Delete #${channel.name} and its message history?`)) {
        return;
    }
    try {
        await authorizedFetch(
            `/servers/${serverId}/channels/${channel.id}`,
            { method: "DELETE" }
        );
        await loadServerManagement();
        channelManagementMessage.textContent = `#${channel.name} was deleted.`;
    } catch (error) {
        channelManagementMessage.textContent = error.message;
    }
}

document.getElementById("regenerate-invite").addEventListener("click", async() => {
    if (!state.selectedServer ||
        !window.confirm("The current invite will stop working. Regenerate it?")) {
        return;
    }
    try {
        const invite = await apiRequest(
            `/servers/${state.selectedServer.id}/invite/regenerate`,
            { method: "POST" }
        );
        inviteCodeInput.value = invite.invite_code;
        inviteMessage.textContent = "Invite code regenerated; the old code is invalid.";
    } catch (error) {
        inviteMessage.textContent = error.message;
    }
});

document.getElementById("transfer-ownership").addEventListener("click", async() => {
    if (!state.selectedServer) {
        return;
    }
    const ownerSelect = document.getElementById("transfer-owner");
    const memberId = Number(ownerSelect.value);
    const member = ownerSelect.selectedOptions[0];
    if (!member || !window.confirm(
        `Transfer ownership to ${member.textContent}? You will lose owner controls.`
    )) {
        return;
    }
    try {
        await apiRequest(`/servers/${state.selectedServer.id}/owner`, {
            method: "PUT",
            body: JSON.stringify({ user_id: memberId })
        });
        serverManagementDialog.close();
        await refreshServers();
        showNotice(`Server ownership transferred to ${member.textContent}.`);
    } catch (error) {
        memberMessage.textContent = error.message;
    }
});

const settingsDialog = document.getElementById("settings-dialog");
const settingsForm = document.getElementById("settings-form");
const profilePictureInput = document.getElementById("profile-picture");
const settingsMessage = document.getElementById("settings-message");
let pendingAvatarData;
let avatarReadPending = false;
let avatarReadVersion = 0;

document.getElementById("open-settings").addEventListener("click", () => {
    settingsForm.elements.nickname.value = state.profile.nickname;
    settingsForm.elements.theme.value = state.profile.theme;
    settingsForm.elements.message_density.value = state.profile.message_density;
    settingsForm.elements.accent_color.value = state.profile.accent_color;
    settingsForm.elements.highlight_tags.checked = state.profile.highlight_tags;
    settingsForm.elements.notifications_enabled.checked =
        state.profile.notifications_enabled;
    profilePictureInput.value = "";
    pendingAvatarData = undefined;
    avatarReadPending = false;
    avatarReadVersion++;
    settingsMessage.textContent = "";
    renderAccountProfile();
    settingsDialog.showModal();
});

profilePictureInput.addEventListener("change", () => {
    const file = profilePictureInput.files[0];
    if (!file) {
        return;
    }
    const readVersion = ++avatarReadVersion;
    const allowedTypes = ["image/png", "image/jpeg", "image/webp", "image/gif"];
    if (!allowedTypes.includes(file.type) || file.size > 256 * 1024) {
        settingsMessage.textContent =
            "Choose a PNG, JPEG, WebP, or GIF image smaller than 256 KB.";
        profilePictureInput.value = "";
        pendingAvatarData = undefined;
        avatarReadPending = false;
        return;
    }
    avatarReadPending = true;
    const reader = new FileReader();
    reader.addEventListener("load", () => {
        if (readVersion !== avatarReadVersion) {
            return;
        }
        pendingAvatarData = reader.result;
        avatarReadPending = false;
        renderAvatar(
            document.getElementById("profile-avatar-preview"),
            pendingAvatarData,
            state.user && state.user.username || "Signed in"
        );
        settingsMessage.textContent = "Profile picture ready to save.";
    });
    reader.addEventListener("error", () => {
        if (readVersion !== avatarReadVersion) {
            return;
        }
        settingsMessage.textContent = "Could not read the selected image.";
        pendingAvatarData = undefined;
        avatarReadPending = false;
    });
    reader.readAsDataURL(file);
});

document.getElementById("clear-profile-picture").addEventListener("click", () => {
    profilePictureInput.value = "";
    pendingAvatarData = null;
    avatarReadPending = false;
    avatarReadVersion++;
    renderAvatar(
        document.getElementById("profile-avatar-preview"),
        null,
        state.user && state.user.username || "Signed in"
    );
    settingsMessage.textContent = "Profile picture will be removed when saved.";
});

settingsForm.elements.nickname.addEventListener("input", () => {
    const username = state.user && state.user.username || "Signed in";
    document.getElementById("profile-name-preview").textContent =
        displayName(username, settingsForm.elements.nickname.value.trim());
});

settingsForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = document.getElementById("save-settings");
    const notificationsEnabled = settingsForm.elements.notifications_enabled.checked;
    button.disabled = true;
    settingsMessage.textContent = "";
    try {
        if (avatarReadPending) {
            throw new Error("Wait for the profile picture to finish loading.");
        }
        if (notificationsEnabled) {
            if (typeof Notification === "undefined") {
                throw new Error("Desktop notifications are not supported here.");
            }
            if (Notification.permission === "default") {
                await Notification.requestPermission();
            }
            if (Notification.permission !== "granted") {
                throw new Error("Allow notifications in your browser or app settings.");
            }
        }
        const updates = {
            nickname: settingsForm.elements.nickname.value.trim(),
            theme: settingsForm.elements.theme.value,
            accent_color: settingsForm.elements.accent_color.value,
            message_density: settingsForm.elements.message_density.value,
            highlight_tags: settingsForm.elements.highlight_tags.checked,
            notifications_enabled: notificationsEnabled
        };
        if (pendingAvatarData !== undefined) {
            updates.avatar_data = pendingAvatarData;
        }
        state.profile = await apiRequest("/me/settings", {
            method: "PATCH",
            body: JSON.stringify(updates)
        });
        applyTheme();
        renderAccountProfile();
        renderMessages();
        settingsDialog.close();
        showNotice("Profile settings saved.");
    } catch (error) {
        settingsMessage.textContent = error.message;
    } finally {
        button.disabled = false;
    }
});

document.getElementById("logout-button").addEventListener("click", async() => {
    const button = document.getElementById("logout-button");
    button.disabled = true;
    try {
        await authorizedFetch("/auth/logout", { method: "POST" });
    } catch (error) {
        showNotice(`Could not sign out safely: ${error.message}`);
        button.disabled = false;
        return;
    }
    disconnectWebSocket();
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
    window.location.replace("index.html");
});