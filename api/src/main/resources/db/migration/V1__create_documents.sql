create table documents (
    id         uuid                     primary key,
    owner_id   varchar(255)             not null,
    title      varchar(255)             not null,
    content    text                     not null,
    created_at timestamp with time zone not null
);

-- Every read filters by owner, newest first.
create index documents_owner_created_idx on documents (owner_id, created_at desc);
