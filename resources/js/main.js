if (typeof NL_PORT !== "undefined" && typeof NL_TOKEN !== "undefined") {
    Neutralino.init();
    Neutralino.events.on("windowClose", () => {
        Neutralino.app.exit();
    });
}

const API_URL_KEY = "zircon.apiUrl";
const TOKEN_KEY = "zircon.accessToken";
const USER_KEY = "zircon.user";
const E2EE_DEVICE_ID_KEY = "zircon.e2ee.deviceId";
const E2EE_DEVICE_PRIVATE_KEY = "zircon.e2ee.devicePrivateKey";
const E2EE_DEVICE_PUBLIC_KEY = "zircon.e2ee.devicePublicKey";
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
let accessToken = localStorage.getItem(TOKEN_KEY);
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
const emojiPickerToggle = document.getElementById("emoji-picker-toggle");
const emojiPicker = document.getElementById("emoji-picker");
const deleteMessageDialog = document.getElementById("delete-message-dialog");
const deleteMessageForm = document.getElementById("delete-message-form");
let pendingMessageDelete = null;
const chatNotice = document.getElementById("chat-notice");
const directMessageList = document.getElementById("direct-message-list");
const replyPreview = document.getElementById("reply-preview");
const replyPreviewText = document.getElementById("reply-preview-text");
const noticeTimer = { id: null };
const state = {
    user: null,
    e2eePrivateKey: null,
    e2eeResourceKeys: new Map(),
    servers: [],
    channels: [],
    directConversations: [],
    selectedServer: null,
    selectedChannel: null,
    selectedConversation: null,
    serverRole: "member",
    unread: { channels: {}, direct_messages: {} },
    notifiedActivity: new Set(),
    activityInitialized: false,
    replyTo: null,
    editingMessage: null,
    reactionTarget: null,
    websocket: null,
    reconnectTimer: null,
    selectionVersion: 0,
    activeView: "channel",
    maxFileSizeMb: 10,
    messageWordLimit: 500,
    profile: {
        nickname: "",
        avatar_data: null,
        theme: "light",
        font_color: null,
        background_color: null,
        background_image_data: null,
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
            credentials: "include",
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
        try {
            const refreshResponse = await fetch(`${apiUrl}/api/auth/refresh`, {
                method: "POST",
                credentials: "include"
            });
            if (refreshResponse.ok) {
                const refreshed = await refreshResponse.json();
                localStorage.setItem(TOKEN_KEY, refreshed.access_token);
                accessToken = refreshed.access_token;
                return authorizedFetch(path, options);
            }
        } catch (error) {
            console.error("Could not refresh the Zircon session.", error);
        }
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

async function ensureE2EEKey() {
    const existing = await apiRequest("/e2ee/me");
    if (existing && existing.public_key) {
        const recoveryPhrase = window.prompt(
            "Enter your Zircon recovery phrase to unlock encrypted messages:"
        );
        if (!recoveryPhrase) {
            throw new Error("Your recovery phrase is required to open encrypted messages.");
        }
        state.e2eePrivateKey = await e2eeUnlockAccountKey(
            existing.private_key_envelope,
            recoveryPhrase,
            existing.salt
        );
        return;
    }

    const recoveryPhrase = e2eeGenerateRecoveryPhrase();
    const accountKey = await e2eeCreateAccountKey(recoveryPhrase);
    await apiRequest("/e2ee/me", {
        method: "PUT",
        body: JSON.stringify(accountKey)
    });
    window.alert(
        "Save this recovery phrase securely. It is the only way to recover encrypted messages:\n\n" +
        recoveryPhrase
    );
    const saved = await apiRequest("/e2ee/me");
    state.e2eePrivateKey = await e2eeUnlockAccountKey(
        saved.private_key_envelope,
        recoveryPhrase,
        saved.salt
    );
}

async function ensureE2EEDevice() {
    let deviceId = localStorage.getItem(E2EE_DEVICE_ID_KEY);
    let devicePrivateKeyJson = localStorage.getItem(E2EE_DEVICE_PRIVATE_KEY);
    let publicKey = localStorage.getItem(E2EE_DEVICE_PUBLIC_KEY);
    if (!deviceId) {
        deviceId = crypto.randomUUID();
        localStorage.setItem(E2EE_DEVICE_ID_KEY, deviceId);
    }
    let deviceKeyPair;
    if (devicePrivateKeyJson) {
        const privateKey = await e2eeImportPrivateDeviceKey(devicePrivateKeyJson);
        deviceKeyPair = { privateKey };
    } else {
        deviceKeyPair = await e2eeCreateDeviceKeyPair();
        devicePrivateKeyJson = await e2eeExportPrivateKey(deviceKeyPair);
        publicKey = await e2eeExportPublicKey(deviceKeyPair);
        localStorage.setItem(E2EE_DEVICE_PRIVATE_KEY, devicePrivateKeyJson);
        localStorage.setItem(E2EE_DEVICE_PUBLIC_KEY, publicKey);
    }
    if (!publicKey) {
        throw new Error("The encrypted-device public key is missing.");
    }
    await apiRequest("/e2ee/devices", {
        method: "PUT",
        body: JSON.stringify({
            device_id: deviceId,
            public_key: publicKey
        })
    });
    const device = await apiRequest(`/e2ee/devices/${deviceId}`);
    if (!device.approved) {
        const approved = window.confirm(
            "Approve this device for encrypted Zircon messages?"
        );
        if (!approved) {
            throw new Error("This device has not been approved for encrypted messages.");
        }
        const wrappedAccountPrivateKey = await e2eeWrapAccountPrivateKey(
            state.e2eePrivateKey,
            publicKey
        );
        await apiRequest("/e2ee/devices/approve", {
            method: "POST",
            body: JSON.stringify({
                device_id: deviceId,
                wrapped_account_private_key: wrappedAccountPrivateKey
            })
        });
    }
}

async function ensureE2EEResourceKey(resourceType, resourceId) {
    const mapKey = `${resourceType}:${resourceId}`;
    if (state.e2eeResourceKeys.has(mapKey)) {
        return state.e2eeResourceKeys.get(mapKey);
    }
    const shares = await apiRequest(
        `/e2ee/shares/${resourceType}/${resourceId}`
    );
    const ownShare = shares.find(
        share => share.recipient_id === state.user.id
    );
    if (ownShare) {
        const resourceKey = await e2eeUnwrapResourceKey(
            ownShare.wrapped_key,
            state.e2eePrivateKey
        );
        state.e2eeResourceKeys.set(mapKey, resourceKey);
        return resourceKey;
    }

    const recipients = await apiRequest(
        `/e2ee/resources/${resourceType}/${resourceId}/keys`
    );
    if (!recipients.length) {
        throw new Error("No members in this conversation have an E2EE key.");
    }
    const resourceKey = await e2eeCreateResourceKey();
    for (const recipient of recipients) {
        const wrappedKey = await e2eeWrapResourceKey(
            resourceKey,
            recipient.public_key
        );
        await apiRequest("/e2ee/shares", {
            method: "PUT",
            body: JSON.stringify({
                resource_type: resourceType,
                resource_id: resourceId,
                recipient_id: recipient.user_id,
                wrapped_key: wrappedKey,
                wrapping_public_key: recipient.public_key
            })
        });
    }
    state.e2eeResourceKeys.set(mapKey, resourceKey);
    return resourceKey;
}

async function decryptE2EEMessage(message, resourceType, resourceId) {
    if (!message) {
        return message;
    }
    const hasEncryptedContent = typeof message.content === "string" &&
        message.content.startsWith("e2ee:");
    const hasEncryptedFileName = typeof message.file_name === "string" &&
        message.file_name.startsWith("e2ee:");
    if (!hasEncryptedContent && !hasEncryptedFileName) {
        return message;
    }
    try {
        const resourceKey = await ensureE2EEResourceKey(
            resourceType,
            resourceId
        );
        const decrypted = { ...message };
        if (typeof message.content === "string" &&
            message.content.startsWith("e2ee:")) {
            decrypted.content = await e2eeDecryptText(
                message.content.slice("e2ee:".length),
                resourceKey
            );
        }
        if (typeof message.file_name === "string" &&
            message.file_name.startsWith("e2ee:")) {
            decrypted.file_name = await e2eeDecryptText(
                message.file_name.slice("e2ee:".length),
                resourceKey
            );
        }
        return decrypted;
    } catch (error) {
        console.error("Could not decrypt message.", error);
        return { ...message, content: "[Encrypted message unavailable]" };
    }
}

async function startApp() {
    try {
        await ensureE2EEKey();
        await ensureE2EEDevice();
        const [settings, servers, profile, conversations, unread] = await Promise.all([
            apiRequest("/settings"),
            apiRequest("/servers"),
            apiRequest("/me/settings"),
            apiRequest("/dms"),
            apiRequest("/unread")
        ]);
        state.maxFileSizeMb = settings.max_file_size_mb;
        state.messageWordLimit = settings.message_word_limit;
        updateMessageWarning();
        state.servers = servers;
        state.profile = profile;
        state.directConversations = conversations;
        state.unread = unread;
        applyTheme();
        renderAccountProfile();
        renderServers();
        renderDirectConversations();
        await refreshActivity(false);
        if (state.servers.length) {
            await selectServer(state.servers[0]);
        } else if (state.directConversations.length) {
            await selectDirectConversation(state.directConversations[0]);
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
            if (state.selectedServer) {
                state.serverRole =
                    state.selectedServer.owner_id ===
                        (state.user && state.user.id) ?
                        "owner" :
                        (await apiRequest(
                            `/servers/${selectedServerId}/role`
                        )).role;
            }
        }
        updateServerControls();
        if (state.selectedServer && state.selectedServer.id === deletedServerId) {
            state.selectedServer = null;
            state.selectedChannel = null;
            state.selectedConversation = null;
            state.channels = [];
            disconnectWebSocket();
            updateServerControls();
            state.messages.clear();
            renderServers();
            renderDirectConversations();
            channelList.replaceChildren();
            serverName.textContent = "Your servers";
            channelHeading.textContent = "Choose a channel";
            connectionStatus.textContent = "Loading...";
            setEmptyState("Choose a server to see its channels.");
            if (servers.length) {
                await selectServer(servers[0]);
            } else if (state.directConversations.length) {
                await selectDirectConversation(state.directConversations[0]);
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
            emojiPickerToggle.disabled = true;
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
    if (state.profile.background_image_data) {
        document.body.style.setProperty(
            "--app-background-image",
            `url("${state.profile.background_image_data}")`
        );
        document.body.style.setProperty("--app-background-size", "cover");
    } else {
        document.body.style.removeProperty("--app-background-image");
        document.body.style.removeProperty("--app-background-size");
    }
    if (state.profile.background_color) {
        document.body.style.setProperty(
            "--app-bg",
            state.profile.background_color
        );
    } else {
        document.body.style.removeProperty("--app-bg");
    }
    if (state.profile.font_color) {
        document.body.style.setProperty(
            "--message-text-color",
            state.profile.font_color
        );
    } else {
        document.body.style.removeProperty("--message-text-color");
    }
}

function defaultMessageFontColor(theme) {
    return {
        light: "#20352e",
        dark: "#dfe8ee",
        abyss: "#dbeaff"
    }[theme] || "#20352e";
}

function defaultBackgroundColor(theme) {
    return {
        light: "#edf2ef",
        dark: "#111820",
        abyss: "#071629"
    }[theme] || "#edf2ef";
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
    document.getElementById("manage-server").hidden =
        state.activeView !== "channel" ||
        (!isOwner && state.serverRole !== "moderator");
    document.getElementById("open-channel-dialog").disabled =
        state.activeView !== "channel" || !isOwner;
}

async function selectServer(server) {
    state.selectedServer = server;
    state.selectedChannel = null;
    state.selectedConversation = null;
    state.activeView = "channel";
    state.serverRole = server.owner_id === (state.user && state.user.id) ?
        "owner" :
        "member";
    clearComposerContext();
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
    emojiPickerToggle.disabled = true;
    sendButton.disabled = true;
    updateServerControls();
    renderServers();
    renderDirectConversations();
    document.getElementById("show-pins").hidden = true;
    channelList.replaceChildren();
    setEmptyState("Choose a channel to see its messages.");

    try {
        if (state.serverRole !== "owner") {
            const role = await apiRequest(`/servers/${server.id}/role`);
            if (!state.selectedServer || state.selectedServer.id !== server.id) {
                return;
            }
            state.serverRole = role.role;
            updateServerControls();
        }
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
        const label = document.createElement("span");
        label.textContent =
            `#  ${channel.name}${channel.read_only ? " (read-only)" : ""}`;
        button.append(label);
        button.dataset.channelId = String(channel.id);
        button.setAttribute(
            "aria-pressed",
            String(state.selectedChannel && state.selectedChannel.id === channel.id)
        );
        appendUnreadBadge(button, state.unread.channels[channel.id]);
        button.addEventListener("click", () => void selectChannel(channel));
        channelList.append(button);
    }
}

function appendUnreadBadge(container, count) {
    if (!count) {
        return;
    }
    const badge = document.createElement("span");
    badge.className = "unread-badge";
    badge.textContent = count > 99 ? "99+" : String(count);
    container.append(badge);
}

function renderDirectConversations() {
    directMessageList.replaceChildren();
    for (const conversation of state.directConversations) {
        const button = document.createElement("button");
        button.type = "button";
        button.className = "direct-message-button";
        button.setAttribute(
            "aria-pressed",
            String(
                state.selectedConversation &&
                state.selectedConversation.id === conversation.id
            )
        );
        const name = document.createElement("span");
        name.textContent = displayName(
            conversation.other_username,
            conversation.other_nickname
        );
        button.append(name);
        appendUnreadBadge(
            button,
            state.unread.direct_messages[conversation.id]
        );
        button.addEventListener("click", () => {
            void selectDirectConversation(conversation);
        });
        directMessageList.append(button);
    }
}

async function refreshUnread() {
    try {
        state.unread = await apiRequest("/unread");
        renderChannels(state.channels);
        renderDirectConversations();
    } catch (error) {
        showNotice(error.message);
    }
}

async function refreshDirectConversations() {
    try {
        state.directConversations = await apiRequest("/dms");
        renderDirectConversations();
    } catch (error) {
        showNotice(error.message);
    }
}

async function refreshActivity(notify = true) {
    try {
        const messages = await apiRequest("/activity");
        for (const message of messages.reverse()) {
            const key =
                `${message.conversation_id ? "direct" : "channel"}:${message.id}`;
            if (!state.notifiedActivity.has(key)) {
                if (state.activityInitialized && notify) {
                    notifyForMessage(message);
                }
                state.notifiedActivity.add(key);
            }
        }
        state.activityInitialized = true;
        if (state.notifiedActivity.size > 500) {
            state.notifiedActivity = new Set(
                Array.from(state.notifiedActivity).slice(-250)
            );
        }
    } catch (error) {
        showNotice(error.message);
    }
}

async function selectDirectConversation(conversation) {
    const version = ++state.selectionVersion;
    state.activeView = "direct";
    state.selectedChannel = null;
    state.selectedConversation = conversation;
    clearComposerContext();
    disconnectWebSocket();
    state.messages.clear();
    state.historyHasMore = false;
    state.historyLoading = false;
    state.searchActive = false;
    messageSearchInput.value = "";
    messageSearchInput.disabled = true;
    messageSearchStatus.textContent = "";
    updateHistoryControls();
    renderChannels(state.channels);
    renderDirectConversations();
    updateServerControls();
    channelHeading.textContent = `@ ${displayName(
        conversation.other_username,
        conversation.other_nickname
    )}`;
    connectionStatus.textContent = "Loading messages...";
    messageInput.disabled = false;
    messageInput.placeholder =
        `Message @${displayName(
            conversation.other_username,
            conversation.other_nickname
        )}`;
    attachmentInput.disabled = true;
    attachmentInput.value = "";
    attachmentName.textContent = "";
    emojiPickerToggle.disabled = false;
    sendButton.disabled = false;
    document.getElementById("show-pins").hidden = true;
    setEmptyState("No direct messages yet. Say hello.");
    try {
        const messages = await apiRequest(
            `/dms/${conversation.id}/messages?limit=50`
        );
        if (version !== state.selectionVersion) {
            return;
        }
        for (const message of messages) {
            const decrypted = await decryptE2EEMessage(
                message,
                "direct",
                conversation.id
            );
            state.messages.set(decrypted.id, decrypted);
        }
        state.historyHasMore = messages.length === 50;
        updateHistoryControls();
        renderMessages();
        await authorizedFetch(`/dms/${conversation.id}/read`, {
            method: "POST"
        });
        void refreshUnread();
        connectionStatus.textContent = "Connecting to direct messages...";
        connectDirectWebSocket(conversation.id);
    } catch (error) {
        if (version === state.selectionVersion) {
            connectionStatus.textContent = "Could not load messages.";
            showNotice(error.message);
        }
    }
}

async function selectChannel(channel) {
    const version = ++state.selectionVersion;
    state.selectedChannel = channel;
    state.selectedConversation = null;
    state.activeView = "channel";
    clearComposerContext();
    renderDirectConversations();
    disconnectWebSocket();
    state.messages.clear();
    state.historyHasMore = false;
    state.searchActive = false;
    state.historyLoading = false;
    messageSearchInput.value = "";
    messageSearchInput.disabled = false;
    messageSearchStatus.textContent = "";
    updateHistoryControls();
    updateServerControls();
    document.getElementById("show-pins").hidden = false;
    renderChannels(state.channels);
    channelHeading.textContent = `# ${channel.name}`;
    connectionStatus.textContent = "Loading messages...";
    const canSend = !channel.read_only ||
        state.serverRole === "owner" || state.serverRole === "moderator";
    attachmentInput.value = "";
    attachmentName.textContent = "";
    messageInput.disabled = !canSend;
    attachmentInput.disabled = !canSend;
    emojiPickerToggle.disabled = !canSend;
    sendButton.disabled = !canSend;
    messageInput.placeholder = canSend ?
        `Message #${channel.name}` :
        "This channel is read-only.";
    setEmptyState("No messages yet. Start the conversation.");

    try {
        const messages = await apiRequest(
            `/servers/${state.selectedServer.id}/channels/${channel.id}/messages?limit=50`
        );
        if (version !== state.selectionVersion) {
            return;
        }
        for (const message of messages) {
            const decrypted = await decryptE2EEMessage(
                message,
                "channel",
                channel.id
            );
            state.messages.set(decrypted.id, decrypted);
        }
        if (!document.hidden) {
            await authorizedFetch(
                `/servers/${state.selectedServer.id}/channels/${channel.id}/read`,
                { method: "POST" }
            );
            void refreshUnread();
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
        (!state.selectedChannel && !state.selectedConversation) ||
        !state.historyHasMore || state.searchActive;
    loadOlderMessagesButton.disabled = state.historyLoading;
    clearMessageSearchButton.hidden = !state.searchActive;
    messageSearchInput.disabled = !state.selectedChannel;
    const searchButton = messageSearchForm.querySelector('button[type="submit"]');
    searchButton.disabled = !state.selectedChannel;
}

async function loadOlderMessages() {
    const isDirect = state.activeView === "direct";
    if ((!isDirect && (!state.selectedServer || !state.selectedChannel)) ||
        (isDirect && !state.selectedConversation) ||
        !state.historyHasMore || state.historyLoading || state.searchActive) {
        return;
    }
    const serverId = state.selectedServer && state.selectedServer.id;
    const channelId = state.selectedChannel && state.selectedChannel.id;
    const conversationId =
        state.selectedConversation && state.selectedConversation.id;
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
        const path = isDirect ?
            `/dms/${conversationId}/messages?limit=50&before_id=${oldestMessageId}` :
            `/servers/${serverId}/channels/${channelId}/messages` +
                `?limit=50&before_id=${oldestMessageId}`;
        const messages = await apiRequest(path);
        if (version !== state.selectionVersion) {
            return;
        }
        for (const message of messages) {
            const decrypted = await decryptE2EEMessage(
                message,
                isDirect ? "direct" : "channel",
                isDirect ? conversationId : channelId
            );
            state.messages.set(decrypted.id, decrypted);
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
        const entry = document.createElement("div");
        entry.className = "message-entry";
        entry.tabIndex = state.activeView === "channel" ? 0 : -1;
        article.append(entry);
        if (message.reply_to_id && message.reply_content) {
            const quote = document.createElement("blockquote");
            quote.className = "message-quote";
            quote.textContent =
                `Replying to ${message.reply_author_username || "a message"}: ` +
                message.reply_content.slice(0, 180);
            entry.append(quote);
        }
        const line = document.createElement("div");
        line.className = "message-line";
        if (message.content) {
            const content = document.createElement("p");
            if (state.profile.highlight_tags) {
                appendHighlightedTags(content, message.content);
            } else {
                content.textContent = message.content;
            }
            line.append(content);
        }
        if (message.edited_at) {
            const edited = document.createElement("span");
            edited.className = "message-edited-label";
            edited.textContent = "edited";
            line.append(edited);
        }
        entry.append(line);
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
            entry.append(attachment);
        }
        if (state.activeView === "channel") {
            renderMessageActions(entry, message);
        }
        if (message.pinned_at) {
            const pinned = document.createElement("span");
            pinned.className = "message-pin-label";
            pinned.textContent = "Pinned";
            entry.append(pinned);
        }
        previousMessage = message;
    }
    for (const group of messageList.querySelectorAll(".message")) {
        const actionBars = Array.from(
            group.querySelectorAll(".message-actions")
        );
        if (!actionBars.length) {
            continue;
        }
        const groupBounds = group.getBoundingClientRect();
        const actionWidth = Math.max(
            ...actionBars.map((actions) => actions.getBoundingClientRect().width)
        );
        const timeBounds = group.querySelector(".message-meta time")
            .getBoundingClientRect();
        const listBounds = messageList.getBoundingClientRect();
        const headerSpace = groupBounds.right - timeBounds.right;
        const rightSpace = listBounds.right - groupBounds.right;
        if (
            headerSpace < actionWidth + 8 &&
            rightSpace >= actionWidth + 8
        ) {
            group.classList.add("message-actions-outside");
        }
    }
    if (shouldScroll) {
        messageList.scrollTop = messageList.scrollHeight;
    }
}

function renderMessageActions(entry, message) {
    const actions = document.createElement("div");
    actions.className = "message-actions";
    const reactions = document.createElement("div");
    reactions.className = "message-reactions";
    for (const reaction of message.reactions || []) {
        const button = document.createElement("button");
        button.type = "button";
        button.className = "message-reaction";
        button.textContent = `${reaction.emoji} ${reaction.count}`;
        button.setAttribute("aria-pressed", String(reaction.reacted));
        button.addEventListener("click", () => {
            void toggleMessageReaction(message, reaction.emoji, reaction.reacted);
        });
        reactions.append(button);
    }
    const addReaction = document.createElement("button");
    addReaction.type = "button";
    addReaction.className = "message-reaction";
    addReaction.textContent = "+";
    addReaction.title = "Add reaction";
    addReaction.setAttribute("aria-label", "Add reaction");
    addReaction.addEventListener("click", () => {
        openEmojiPicker(message);
    });
    reactions.append(addReaction);
    actions.append(reactions);

    const controls = document.createElement("div");
    controls.className = "message-controls";
    const canSend = !state.selectedChannel.read_only ||
        state.serverRole === "owner" || state.serverRole === "moderator";
    if (canSend) {
        const reply = document.createElement("button");
        reply.type = "button";
        reply.className = "message-action-icon";
        reply.textContent = "↩";
        reply.title = "Reply";
        reply.setAttribute("aria-label", "Reply");
        reply.addEventListener("click", () => {
            clearComposerContext();
            state.replyTo = message;
            updateReplyPreview();
            messageInput.focus();
        });
        controls.append(reply);
    }
    const canManage = message.author_id === (state.user && state.user.id) ||
        state.serverRole === "owner" || state.serverRole === "moderator";
    if (canManage) {
        const edit = document.createElement("button");
        edit.type = "button";
        edit.className = "message-action-icon";
        edit.textContent = "✎";
        edit.title = "Edit";
        edit.setAttribute("aria-label", "Edit");
        edit.addEventListener("click", () => {
            clearComposerContext();
            state.editingMessage = message;
            messageInput.value = message.content || "";
            messageInput.disabled = false;
            sendButton.disabled = false;
            emojiPickerToggle.disabled = false;
            attachmentInput.disabled = true;
            attachmentInput.value = "";
            attachmentName.textContent = "";
            sendButton.textContent = "Save";
            updateReplyPreview();
            updateMessageWarning();
            messageInput.focus();
            messageInput.setSelectionRange(
                messageInput.value.length,
                messageInput.value.length
            );
        });
        controls.append(edit);
        const remove = document.createElement("button");
        remove.type = "button";
        remove.className = "message-action-icon";
        remove.textContent = "×";
        remove.title = "Delete";
        remove.setAttribute("aria-label", "Delete");
        remove.addEventListener("click", () => {
            pendingMessageDelete = message;
            deleteMessageDialog.showModal();
        });
        controls.append(remove);
    }
    if (state.serverRole === "owner" || state.serverRole === "moderator") {
        const pin = document.createElement("button");
        pin.type = "button";
        pin.className = "message-action-icon";
        pin.textContent = "⌖";
        pin.title = message.pinned_at ? "Unpin" : "Pin";
        pin.setAttribute("aria-label", message.pinned_at ? "Unpin" : "Pin");
        pin.addEventListener("click", () => {
            void setMessagePin(message, !message.pinned_at);
        });
        controls.append(pin);
    }
    actions.append(controls);
    entry.append(actions);
}

function messageApiPath(message) {
    return `/servers/${state.selectedServer.id}/channels/${message.channel_id}` +
        `/messages/${message.id}`;
}

async function deleteMessage(message) {
    try {
        await authorizedFetch(messageApiPath(message), { method: "DELETE" });
        state.messages.delete(message.id);
        renderMessages();
    } catch (error) {
        showNotice(error.message);
    }
}

deleteMessageForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const message = pendingMessageDelete;
    pendingMessageDelete = null;
    deleteMessageDialog.close();
    if (message) {
        void deleteMessage(message);
    }
});

document.getElementById("cancel-delete-message").addEventListener("click", () => {
    pendingMessageDelete = null;
    deleteMessageDialog.close();
});

deleteMessageDialog.addEventListener("cancel", () => {
    pendingMessageDelete = null;
});

async function toggleMessageReaction(message, emoji, reacted) {
    try {
        const path = `${messageApiPath(message)}/reactions`;
        const updated = reacted ?
            await apiRequest(`${path}?emoji=${encodeURIComponent(emoji)}`, {
                method: "DELETE"
            }) :
            await apiRequest(path, {
                method: "POST",
                body: JSON.stringify({ emoji })
            });
        state.messages.set(updated.id, updated);
        renderMessages();
    } catch (error) {
        showNotice(error.message);
    }
}

async function setMessagePin(message, pinned) {
    try {
        const method = pinned ? "POST" : "DELETE";
        const updated = await apiRequest(`${messageApiPath(message)}/pin`, {
            method
        });
        state.messages.set(updated.id, updated);
        renderMessages();
    } catch (error) {
        showNotice(error.message);
    }
}

function updateReplyPreview() {
    if (!replyPreview) {
        return;
    }
    const activeMessage = state.editingMessage || state.replyTo;
    const editing = Boolean(state.editingMessage);
    replyPreview.hidden = !activeMessage;
    replyPreviewText.textContent = editing ?
        `Editing message from ${activeMessage.author_username}` :
        state.replyTo ?
            `Replying to ${state.replyTo.author_username}: ` +
                (state.replyTo.content || "attachment").slice(0, 100) :
            "";
    document.getElementById("cancel-reply").setAttribute(
        "aria-label",
        editing ? "Cancel edit" : "Cancel reply"
    );
}

function clearComposerContext() {
    const wasEditing = Boolean(state.editingMessage);
    state.replyTo = null;
    state.editingMessage = null;
    state.reactionTarget = null;
    closeEmojiPicker();
    if (wasEditing) {
        messageInput.value = "";
        attachmentInput.value = "";
        attachmentName.textContent = "";
        sendButton.textContent = "Send";
        updateMessageWarning();
    }
    const canSend = state.activeView === "direct" ?
        Boolean(state.selectedConversation) :
        Boolean(
            state.selectedChannel &&
            (!state.selectedChannel.read_only ||
                state.serverRole === "owner" ||
                state.serverRole === "moderator")
        );
    messageInput.disabled = !canSend;
    sendButton.disabled = !canSend;
    emojiPickerToggle.disabled = !canSend;
    attachmentInput.disabled = !canSend || state.activeView === "direct";
    updateReplyPreview();
}

const commonEmojis = [
    "😀", "😃", "😄", "😁", "😆", "😂", "🤣", "😊",
    "🙂", "😉", "😍", "🥰", "😘", "😎", "🤔", "🙄",
    "😢", "😭", "😡", "🤯", "🥳", "🤗", "👍", "👎",
    "👏", "🙌", "🙏", "❤️", "💔", "🔥", "🎉", "✨",
    "✅", "❌", "💯", "👀", "🤝", "💀", "☕", "🌟"
];

for (const emoji of commonEmojis) {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = emoji;
    button.title = emoji;
    button.setAttribute("aria-label", emoji);
    button.addEventListener("click", () => {
        const reactionTarget = state.reactionTarget;
        closeEmojiPicker();
        if (reactionTarget) {
            const existing = (reactionTarget.reactions || []).find(
                (reaction) => reaction.emoji === emoji
            );
            void toggleMessageReaction(
                reactionTarget,
                emoji,
                Boolean(existing && existing.reacted)
            );
            return;
        }
        const start = messageInput.selectionStart;
        const end = messageInput.selectionEnd;
        messageInput.setRangeText(emoji, start, end, "end");
        messageInput.dispatchEvent(new Event("input", { bubbles: true }));
        messageInput.focus();
    });
    emojiPicker.append(button);
}

function openEmojiPicker(reactionTarget = null) {
    state.reactionTarget = reactionTarget;
    emojiPicker.hidden = false;
    emojiPickerToggle.setAttribute("aria-expanded", "true");
}

function closeEmojiPicker() {
    emojiPicker.hidden = true;
    emojiPickerToggle.setAttribute("aria-expanded", "false");
    state.reactionTarget = null;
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
    const key =
        `${message.conversation_id ? "direct" : "channel"}:${message.id}`;
    if (state.notifiedActivity.has(key)) {
        return;
    }
    state.notifiedActivity.add(key);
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
    const blob = await response.blob();
    let downloadBlob = blob;
    let downloadName = message.file_name;
    if (message.file_name && message.file_name.startsWith("e2ee:")) {
        const resourceKey = await ensureE2EEResourceKey(
            "channel",
            message.channel_id
        );
        downloadBlob = new Blob([
            await e2eeDecryptBytes(
                await blob.text(),
                resourceKey
            )
        ]);
        downloadName = await e2eeDecryptText(
            message.file_name.slice("e2ee:".length),
            resourceKey
        );
    }
    const objectUrl = URL.createObjectURL(downloadBlob);
    const link = document.createElement("a");
    link.href = objectUrl;
    link.download = downloadName;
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

    websocket.addEventListener("message", async (event) => {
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
            payload.message = await decryptE2EEMessage(
                payload.message,
                "channel",
                channelId
            );
            if (!state.searchActive) {
                state.messages.set(payload.message.id, payload.message);
                renderMessages();
            }
            if (!document.hidden) {
                void authorizedFetch(
                    `/servers/${serverId}/channels/${channelId}/read`,
                    { method: "POST" }
                );
            }
            notifyForMessage(payload.message);
            void refreshUnread();
        } else if (payload.type === "message_updated" ||
            payload.type === "message_changed") {
            void refreshMessageItem(serverId, channelId, payload.message_id);
        } else if (payload.type === "message_deleted") {
            state.messages.delete(payload.message_id);
            for (const message of state.messages.values()) {
                if (message.reply_to_id === payload.message_id) {
                    message.reply_to_id = null;
                    message.reply_content = null;
                    message.reply_author_username = null;
                }
            }
            renderMessages();
        } else if (payload.type === "data_restored" ||
            payload.type === "server_state_changed") {
            state.websocket = null;
            websocket.close(4404, "Server data changed.");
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

function connectDirectWebSocket(conversationId) {
    if (state.reconnectTimer !== null) {
        clearTimeout(state.reconnectTimer);
        state.reconnectTimer = null;
    }
    const websocketUrl = new URL(apiUrl);
    websocketUrl.protocol = websocketUrl.protocol === "https:" ? "wss:" : "ws:";
    websocketUrl.pathname =
        `${websocketUrl.pathname.replace(/\/+$/, "")}/api/dms/${conversationId}/ws`;
    websocketUrl.search = "";
    websocketUrl.hash = "";
    let websocket;
    try {
        websocket = new WebSocket(websocketUrl);
    } catch (error) {
        connectionStatus.textContent = "Could not connect to direct messages.";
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
    websocket.addEventListener("message", async (event) => {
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
        if (payload.type === "direct_ready") {
            connectionStatus.textContent = "Connected";
            void refreshDirectMessageHistory(conversationId);
        } else if (payload.type === "direct_message" && payload.message) {
            payload.message = await decryptE2EEMessage(
                payload.message,
                "direct",
                conversationId
            );
            if (state.activeView === "direct" &&
                state.selectedConversation &&
                state.selectedConversation.id === conversationId) {
                state.messages.set(payload.message.id, payload.message);
                renderMessages();
                if (!document.hidden) {
                    void authorizedFetch(`/dms/${conversationId}/read`, {
                        method: "POST"
                    });
                }
            }
            notifyForMessage(payload.message);
            void refreshDirectConversations();
            void refreshUnread();
        } else if (payload.type === "server_state_changed") {
            state.directWebsocket = null;
            websocket.close(4404, "Server data changed.");
            window.location.reload();
        } else if (payload.type === "conversation_deleted") {
            state.websocket = null;
            websocket.close(4404, "This conversation was deleted.");
            void refreshDirectConversations().then(() => {
                if (state.selectedConversation &&
                    state.selectedConversation.id === conversationId) {
                    state.selectedConversation = null;
                    state.messages.clear();
                    setEmptyState("This direct conversation is no longer available.");
                }
            });
        } else if (payload.type === "error") {
            showNotice(payload.detail || "The chat server rejected that message.");
        }
    });
    websocket.addEventListener("close", (event) => {
        if (state.websocket !== websocket) {
            return;
        }
        state.websocket = null;
        if (event.code === 4401 || event.code === 4404) {
            connectionStatus.textContent = "Could not join this conversation.";
            showNotice(event.reason || "The chat server rejected the connection.");
            return;
        }
        connectionStatus.textContent = "Disconnected. Reconnecting...";
        state.reconnectTimer = setTimeout(() => {
            if (state.activeView === "direct" &&
                state.selectedConversation &&
                state.selectedConversation.id === conversationId) {
                connectDirectWebSocket(conversationId);
            }
        }, 2000);
    });
}

async function refreshDirectMessageHistory(conversationId) {
    try {
        const messages = await apiRequest(`/dms/${conversationId}/messages`);
        if (state.activeView !== "direct" ||
            !state.selectedConversation ||
            state.selectedConversation.id !== conversationId) {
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

async function refreshMessageItem(serverId, channelId, messageId) {
    try {
        const message = await apiRequest(
            `/servers/${serverId}/channels/${channelId}/messages/${messageId}`
        );
        if (state.selectedChannel && state.selectedChannel.id === channelId) {
            state.messages.set(message.id, message);
            renderMessages();
        }
    } catch (error) {
        showNotice(error.message);
    }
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

document.getElementById("show-pins").addEventListener("click", async() => {
    if (!state.selectedServer || !state.selectedChannel) {
        return;
    }
    try {
        const messages = await apiRequest(
            `/servers/${state.selectedServer.id}/channels/${state.selectedChannel.id}/pins`
        );
        const list = document.getElementById("pinned-messages");
        list.replaceChildren();
        if (!messages.length) {
            const empty = document.createElement("p");
            empty.className = "empty-state";
            empty.textContent = "No pinned messages in this channel.";
            list.append(empty);
        }
        for (const message of messages) {
            const row = document.createElement("div");
            row.className = "management-row";
            const content = document.createElement("span");
            content.textContent =
                `${message.author_username}: ${message.content || "Attachment"}`;
            row.append(content);
            if (state.serverRole === "owner" || state.serverRole === "moderator") {
                const unpin = document.createElement("button");
                unpin.type = "button";
                unpin.textContent = "Unpin";
                unpin.addEventListener("click", async() => {
                    await setMessagePin(message, false);
                    row.remove();
                });
                row.append(unpin);
            }
            list.append(row);
        }
        document.getElementById("pins-dialog").showModal();
    } catch (error) {
        showNotice(error.message);
    }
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
    const isDirect = state.activeView === "direct";
    if (Number.isInteger(state.messageWordLimit) &&
        countWords(content) > state.messageWordLimit) {
        updateMessageWarning();
        return;
    }
    if (state.editingMessage) {
        if (!content) {
            showNotice("Message cannot be empty.");
            return;
        }
        const editingMessage = state.editingMessage;
        const editingServerId = state.selectedServer && state.selectedServer.id;
        const editingChannelId = state.selectedChannel && state.selectedChannel.id;
        const path = messageApiPath(editingMessage);
        sendButton.disabled = true;
        try {
            const updated = await apiRequest(path, {
                method: "PATCH",
                body: JSON.stringify({ content })
            });
            if (state.editingMessage === editingMessage) {
                clearComposerContext();
            }
            if (
                state.selectedServer &&
                state.selectedServer.id === editingServerId &&
                state.selectedChannel &&
                state.selectedChannel.id === editingChannelId
            ) {
                state.messages.set(updated.id, updated);
                renderMessages();
            }
        } catch (error) {
            showNotice(error.message);
        } finally {
            sendButton.disabled = messageInput.disabled;
        }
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
        const resourceKey = await ensureE2EEResourceKey("channel", channelId);
        const encryptedFile = await e2eeEncryptBytes(
            new Uint8Array(await file.arrayBuffer()),
            resourceKey
        );
        const encryptedFileName = "e2ee:" + await e2eeEncryptText(
            file.name,
            resourceKey
        );
        formData.append(
            "file",
            new Blob([encryptedFile], { type: "application/octet-stream" }),
            encryptedFileName
        );
        formData.append(
            "content",
            content ?
                "e2ee:" + await e2eeEncryptText(content, resourceKey) :
                ""
        );
        if (state.replyTo) {
            formData.append("reply_to_id", String(state.replyTo.id));
        }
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
            state.replyTo = null;
            updateReplyPreview();
        } catch (error) {
            showNotice(error.message);
        } finally {
            sendButton.disabled = !state.selectedChannel;
            attachmentInput.disabled = !state.selectedChannel;
        }
        return;
    }
    if (!content || !state.websocket ||
        state.websocket.readyState !== WebSocket.OPEN) {
        if (content) {
            showNotice("Wait for the chat connection before sending a message.");
        }
        return;
    }
    const resourceType = isDirect ? "direct" : "channel";
    const resourceId = isDirect ?
        state.selectedConversation.id :
        state.selectedChannel.id;
    let encryptedContent;
    try {
        const resourceKey = await ensureE2EEResourceKey(
            resourceType,
            resourceId
        );
        encryptedContent = "e2ee:" + await e2eeEncryptText(
            content,
            resourceKey
        );
    } catch (error) {
        showNotice(error.message);
        return;
    }
    state.websocket.send(JSON.stringify({
        content: encryptedContent,
        ...(isDirect ? {} : {
            reply_to_id: state.replyTo ? state.replyTo.id : null
        })
    }));
    messageInput.value = "";
    state.replyTo = null;
    updateReplyPreview();
    updateMessageWarning();
});

messageInput.addEventListener("input", updateMessageWarning);
emojiPickerToggle.addEventListener("click", () => {
    if (emojiPicker.hidden) {
        openEmojiPicker();
    } else {
        closeEmojiPicker();
    }
});

document.addEventListener("pointerdown", (event) => {
    if (
        !emojiPicker.contains(event.target) &&
        event.target !== emojiPickerToggle
    ) {
        closeEmojiPicker();
    }
});

document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !emojiPicker.hidden) {
        closeEmojiPicker();
    }
});

document.getElementById("cancel-reply").addEventListener("click", () => {
    clearComposerContext();
});

emojiPickerToggle.setAttribute("aria-expanded", "false");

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

document.getElementById("new-direct-message").addEventListener("click", () => {
    document.getElementById("direct-message-message").textContent = "";
    document.getElementById("direct-message-dialog").showModal();
});

document.getElementById("direct-message-form").addEventListener(
    "submit",
    async(event) => {
        event.preventDefault();
        const form = event.currentTarget;
        const button = form.querySelector('button[type="submit"]');
        const message = document.getElementById("direct-message-message");
        button.disabled = true;
        message.textContent = "";
        try {
            const conversation = await apiRequest("/dms", {
                method: "POST",
                body: JSON.stringify({
                    username: form.elements.username.value.trim()
                })
            });
            await refreshDirectConversations();
            const savedConversation = state.directConversations.find(
                (item) => item.id === conversation.id
            ) || conversation;
            form.reset();
            document.getElementById("direct-message-dialog").close();
            await selectDirectConversation(savedConversation);
        } catch (error) {
            message.textContent = error.message;
        } finally {
            button.disabled = false;
        }
    }
);

const serverManagementDialog =
    document.getElementById("server-management-dialog");
const inviteCodeInput = document.getElementById("server-invite-code");
const inviteMessage = document.getElementById("invite-message");
const memberMessage = document.getElementById("member-message");
const channelManagementMessage =
    document.getElementById("channel-management-message");
const moderationMessage = document.getElementById("moderation-message");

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
    moderationMessage.textContent = "";
    try {
        const isOwner = state.serverRole === "owner";
        const requests = [
            apiRequest(`/servers/${serverId}/members`),
            apiRequest(`/servers/${serverId}/channels`),
            apiRequest(`/servers/${serverId}/bans`)
        ];
        if (isOwner) {
            requests.push(apiRequest(`/servers/${serverId}/invite`));
        }
        const [members, channels, bans, invite] = await Promise.all(requests);
        if (!state.selectedServer || state.selectedServer.id !== serverId) {
            return;
        }
        const ownerSections = [
            serverManagementDialog.querySelector(".invite-management"),
            serverManagementDialog.querySelector(".ownership-management"),
            serverManagementDialog.querySelector(".channel-management")
        ];
        for (const section of ownerSections) {
            section.hidden = !isOwner;
        }
        inviteCodeInput.value = isOwner ? invite.invite_code : "";
        document.getElementById("leave-server").hidden = isOwner;
        renderServerMembers(members, state.selectedServer);
        renderManagedChannels(channels, serverId);
        renderServerBans(bans, serverId);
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
        const role = member.id === server.owner_id ? "owner" : member.role;
        name.textContent = `${displayName(member.username, member.nickname)} (${role})`;
        row.append(name);
        if (member.id !== server.owner_id) {
            if (state.serverRole === "owner") {
                const roleButton = document.createElement("button");
                roleButton.type = "button";
                roleButton.textContent =
                    member.role === "moderator" ? "Make member" : "Make moderator";
                roleButton.addEventListener("click", () => {
                    void changeMemberRole(
                        server.id,
                        member,
                        member.role === "moderator" ? "member" : "moderator"
                    );
                });
                row.append(roleButton);
                const option = document.createElement("option");
                option.value = String(member.id);
                option.textContent = member.username;
                ownerSelect.append(option);
            }
            if (state.serverRole === "owner" ||
                (state.serverRole === "moderator" && member.role !== "moderator")) {
                const removeButton = document.createElement("button");
                removeButton.type = "button";
                removeButton.textContent = "Remove";
                removeButton.addEventListener("click", () => {
                    void removeServerMember(server.id, member);
                });
                const banButton = document.createElement("button");
                banButton.type = "button";
                banButton.textContent = "Ban";
                banButton.addEventListener("click", () => {
                    void banServerMember(server.id, member);
                });
                row.append(removeButton, banButton);
            }
        }
        memberList.append(row);
    }
    document.getElementById("transfer-ownership").disabled =
        ownerSelect.options.length === 0;
}

function renderServerBans(bans, serverId) {
    const list = document.getElementById("server-bans");
    list.replaceChildren();
    for (const banned of bans) {
        const row = document.createElement("div");
        row.className = "management-row";
        const name = document.createElement("span");
        name.textContent = banned.username;
        const unban = document.createElement("button");
        unban.type = "button";
        unban.textContent = "Unban";
        unban.addEventListener("click", () => {
            void unbanServerMember(serverId, banned);
        });
        row.append(name, unban);
        list.append(row);
    }
}

async function changeMemberRole(serverId, member, role) {
    try {
        await apiRequest(`/servers/${serverId}/members/${member.id}/role`, {
            method: "PUT",
            body: JSON.stringify({ role })
        });
        await loadServerManagement();
        memberMessage.textContent =
            `${member.username} is now a ${role}.`;
    } catch (error) {
        memberMessage.textContent = error.message;
    }
}

async function banServerMember(serverId, member) {
    if (!window.confirm(`Ban ${member.username} from this server?`)) {
        return;
    }
    try {
        await authorizedFetch(`/servers/${serverId}/members/${member.id}/ban`, {
            method: "POST"
        });
        await loadServerManagement();
        moderationMessage.textContent = `${member.username} was banned.`;
    } catch (error) {
        moderationMessage.textContent = error.message;
    }
}

async function unbanServerMember(serverId, member) {
    try {
        await authorizedFetch(`/servers/${serverId}/bans/${member.id}`, {
            method: "DELETE"
        });
        await loadServerManagement();
    } catch (error) {
        moderationMessage.textContent = error.message;
    }
}

function renderManagedChannels(channels, serverId) {
    const channelList = document.getElementById("server-channels");
    channelList.replaceChildren();
    for (const channel of channels) {
        const row = document.createElement("div");
        row.className = "management-row";
        const name = document.createElement("span");
        name.textContent =
            `# ${channel.name}${channel.read_only ? " (read-only)" : ""}`;
        const permissionsButton = document.createElement("button");
        permissionsButton.type = "button";
        permissionsButton.textContent =
            channel.read_only ? "Allow messages" : "Make read-only";
        permissionsButton.addEventListener("click", () => {
            void setChannelReadOnly(serverId, channel, !channel.read_only);
        });
        const deleteButton = document.createElement("button");
        deleteButton.type = "button";
        deleteButton.textContent = "Delete";
        deleteButton.addEventListener("click", () => {
            void deleteServerChannel(serverId, channel);
        });
        row.append(name, permissionsButton, deleteButton);
        channelList.append(row);
    }
}

async function setChannelReadOnly(serverId, channel, readOnly) {
    try {
        await apiRequest(
            `/servers/${serverId}/channels/${channel.id}/permissions`,
            {
                method: "PUT",
                body: JSON.stringify({ read_only: readOnly })
            }
        );
        await refreshChannels();
        await loadServerManagement();
    } catch (error) {
        channelManagementMessage.textContent = error.message;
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

document.getElementById("leave-server").addEventListener("click", async() => {
    if (!state.selectedServer || state.serverRole === "owner") {
        return;
    }
    const server = state.selectedServer;
    if (!window.confirm(`Leave ${server.name}? You will need an invite to rejoin.`)) {
        return;
    }
    try {
        await authorizedFetch(`/servers/${server.id}/leave`, { method: "DELETE" });
        serverManagementDialog.close();
        await refreshServers(server.id);
        showNotice(`You left ${server.name}.`);
    } catch (error) {
        memberMessage.textContent = error.message;
    }
});

const settingsDialog = document.getElementById("settings-dialog");
const settingsForm = document.getElementById("settings-form");
const profilePictureInput = document.getElementById("profile-picture");
const backgroundImageInput = document.getElementById("profile-background-image");
const settingsMessage = document.getElementById("settings-message");
let pendingAvatarData;
let avatarReadPending = false;
let avatarReadVersion = 0;
let pendingBackgroundImageData;
let backgroundImageReadPending = false;
let backgroundImageReadVersion = 0;

document.getElementById("open-settings").addEventListener("click", () => {
    settingsForm.elements.nickname.value = state.profile.nickname;
    settingsForm.elements.theme.value = state.profile.theme;
    settingsForm.elements.font_color.value =
        state.profile.font_color || defaultMessageFontColor(state.profile.theme);
    settingsForm.elements.font_color.dataset.custom =
        String(Boolean(state.profile.font_color));
    settingsForm.elements.background_color.value =
        state.profile.background_color || defaultBackgroundColor(state.profile.theme);
    settingsForm.elements.background_color.dataset.custom =
        String(Boolean(state.profile.background_color));
    backgroundImageInput.value = "";
    pendingBackgroundImageData = undefined;
    backgroundImageReadPending = false;
    backgroundImageReadVersion++;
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

settingsForm.elements.theme.addEventListener("change", () => {
    if (settingsForm.elements.font_color.dataset.custom !== "true") {
        settingsForm.elements.font_color.value =
            defaultMessageFontColor(settingsForm.elements.theme.value);
    }
    if (settingsForm.elements.background_color.dataset.custom !== "true") {
        settingsForm.elements.background_color.value =
            defaultBackgroundColor(settingsForm.elements.theme.value);
    }
});

settingsForm.elements.font_color.addEventListener("input", () => {
    settingsForm.elements.font_color.dataset.custom = "true";
});

document.getElementById("reset-font-color").addEventListener("click", () => {
    settingsForm.elements.font_color.dataset.custom = "false";
    settingsForm.elements.font_color.value =
        defaultMessageFontColor(settingsForm.elements.theme.value);
});

settingsForm.elements.background_color.addEventListener("input", () => {
    settingsForm.elements.background_color.dataset.custom = "true";
});

backgroundImageInput.addEventListener("change", () => {
    const file = backgroundImageInput.files[0];
    if (!file) {
        return;
    }
    const readVersion = ++backgroundImageReadVersion;
    const allowedTypes = ["image/png", "image/jpeg", "image/webp", "image/gif"];
    if (!allowedTypes.includes(file.type) || file.size > 256 * 1024) {
        settingsMessage.textContent =
            "Choose a PNG, JPEG, WebP, or GIF background smaller than 256 KB.";
        backgroundImageInput.value = "";
        pendingBackgroundImageData = undefined;
        backgroundImageReadPending = false;
        return;
    }
    backgroundImageReadPending = true;
    const reader = new FileReader();
    reader.addEventListener("load", () => {
        if (readVersion !== backgroundImageReadVersion) {
            return;
        }
        pendingBackgroundImageData = reader.result;
        backgroundImageReadPending = false;
        settingsMessage.textContent = "Background image ready to save.";
    });
    reader.addEventListener("error", () => {
        if (readVersion !== backgroundImageReadVersion) {
            return;
        }
        pendingBackgroundImageData = undefined;
        backgroundImageReadPending = false;
        settingsMessage.textContent = "Could not read the selected background image.";
    });
    reader.readAsDataURL(file);
});

document.getElementById("clear-background-image").addEventListener("click", () => {
    backgroundImageInput.value = "";
    pendingBackgroundImageData = null;
    backgroundImageReadPending = false;
    backgroundImageReadVersion++;
    settingsMessage.textContent = "Background image will be removed when saved.";
});

document.getElementById("reset-background-color").addEventListener("click", () => {
    settingsForm.elements.background_color.dataset.custom = "false";
    settingsForm.elements.background_color.value =
        defaultBackgroundColor(settingsForm.elements.theme.value);
});

document.getElementById("open-account-security").addEventListener("click", () => {
    settingsDialog.close();
    document.getElementById("account-security-dialog").showModal();
    document.getElementById("password-change-message").textContent = "";
    document.getElementById("delete-account-message").textContent = "";
    document.getElementById("password-change-form").reset();
    document.getElementById("delete-account-form").reset();
});

document.getElementById("password-change-form").addEventListener(
    "submit",
    async(event) => {
        event.preventDefault();
        const form = event.currentTarget;
        const button = form.querySelector('button[type="submit"]');
        const message = document.getElementById("password-change-message");
        button.disabled = true;
        message.textContent = "";
        try {
            await authorizedFetch("/me/password", {
                method: "PATCH",
                body: JSON.stringify({
                    current_password: form.elements.current_password.value,
                    new_password: form.elements.new_password.value
                })
            });
            localStorage.removeItem(TOKEN_KEY);
            localStorage.removeItem(USER_KEY);
            window.location.replace("index.html");
        } catch (error) {
            message.textContent = error.message;
        } finally {
            button.disabled = false;
        }
    }
);

document.getElementById("delete-account-form").addEventListener(
    "submit",
    async(event) => {
        event.preventDefault();
        if (!window.confirm(
            "Permanently delete your account, messages, and all servers you own?"
        )) {
            return;
        }
        const form = event.currentTarget;
        const button = form.querySelector('button[type="submit"]');
        const message = document.getElementById("delete-account-message");
        button.disabled = true;
        message.textContent = "";
        try {
            await authorizedFetch("/me", {
                method: "DELETE",
                body: JSON.stringify({ password: form.elements.password.value })
            });
            disconnectWebSocket();
            localStorage.removeItem(TOKEN_KEY);
            localStorage.removeItem(USER_KEY);
            window.location.replace("index.html");
        } catch (error) {
            message.textContent = error.message;
        } finally {
            button.disabled = false;
        }
    }
);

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
        if (backgroundImageReadPending) {
            throw new Error("Wait for the background image to finish loading.");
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
            font_color: settingsForm.elements.font_color.dataset.custom === "true" ?
                settingsForm.elements.font_color.value :
                null,
            background_color:
                settingsForm.elements.background_color.dataset.custom === "true" ?
                    settingsForm.elements.background_color.value :
                    null,
            accent_color: settingsForm.elements.accent_color.value,
            message_density: settingsForm.elements.message_density.value,
            highlight_tags: settingsForm.elements.highlight_tags.checked,
            notifications_enabled: notificationsEnabled
        };
        if (pendingAvatarData !== undefined) {
            updates.avatar_data = pendingAvatarData;
        }
        if (pendingBackgroundImageData !== undefined) {
            updates.background_image_data = pendingBackgroundImageData;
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

window.addEventListener("focus", () => {
    void refreshUnread();
    void refreshDirectConversations();
    void refreshActivity(false);
});

document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
        return;
    }
    if (state.selectedChannel && state.selectedServer) {
        void authorizedFetch(
            `/servers/${state.selectedServer.id}/channels/${state.selectedChannel.id}/read`,
            { method: "POST" }
        );
    } else if (state.selectedConversation) {
        void authorizedFetch(`/dms/${state.selectedConversation.id}/read`, {
            method: "POST"
        });
    }
    void refreshUnread();
    void refreshActivity(false);
});

setInterval(() => {
    void refreshUnread();
    void refreshDirectConversations();
    if (document.hidden) {
        void refreshActivity();
    }
}, 15000);