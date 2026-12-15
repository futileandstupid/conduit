"""Public perimeter exports for ``conduit.discord`` HTTPS REST v10 connector."""

from conduit.discord.connector import (
    BoundedChannelFetchLimit,
    DiscordConnector,
    DiscordJsonMap,
    DiscordJsonValue,
    DiscordMessageRecord,
    DiscordPostRequest,
    advance_channel_snowflake_watermark,
    post_discord_message_idempotent,
    stage_discord_draft_locally,
)

__all__ = (
    "BoundedChannelFetchLimit",
    "DiscordConnector",
    "DiscordJsonMap",
    "DiscordJsonValue",
    "DiscordMessageRecord",
    "DiscordPostRequest",
    "advance_channel_snowflake_watermark",
    "post_discord_message_idempotent",
    "stage_discord_draft_locally",
)
